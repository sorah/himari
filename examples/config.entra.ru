# frozen_string_literal: true

# Example: Upstream IDP as Entra ID (client authentication via AWS STS outbound identity fed), issue refesh token, revalidate on refresh token usage
require 'himari'
require 'himari/aws'
require 'apigatewayv2_rack'
require 'rack'
require 'rack/session/cookie'
require 'omniauth'
require 'omniauth-entra-id'
require 'httpx'
require 'set'

require 'aws-sdk-sts'

# Monkey patch to support arbitrary dynamic client_attestation, not only x509 based one
module OmniAuth
  module Strategies
    class EntraId
      option :client_assertion, -> { nil }

      def token_params
        super.merge(
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
          client_assertion: get_client_assertion,
        )
      end

      # Nullify the default x509 based client assertion logic
      def client_assertion(*, **) = nil

      def get_client_assertion
        options.client_assertion.call
      end
    end
  end
end

use Apigatewayv2Rack::Middlewares::CloudfrontXff

use Rack::CommonLogger

use(
  Rack::Session::Cookie,
  path: '/',
  expire_after: 3600,
  secure: true,
  secret: ENV.fetch('SECRET_KEY_BASE'),
)

client_id = ENV.fetch('ENTRA_CLIENT_ID')
tenant_id = ENV.fetch('ENTRA_TENANT_ID')
client_assertion = Class.new do
  def initialize
    @sts = Aws::STS::Client.new
  end

  def call
    @sts.get_web_identity_token(
      audience: [ENV.fetch('ENTRA_CLIENT_AUTHENTICATION_AUD'), "api://AzureADTokenExchange"],
      signing_algorithm: "RS256",
      duration_seconds: 300,
    ).web_identity_token
  end
end.new
use OmniAuth::Builder do
  provider(
    :entra_id,
    client_id:,
    tenant_id:,
    certificate_path: '', # dummy to enable x509 client assertion which we override
    client_assertion:,
    pkce: true,
    scope: 'openid profile offline_access',
  )
end

use(
  Himari::Middlewares::Config,
  issuer: 'https://idp.example.net',
  providers: [
    {name: :entra_id, button: 'Log in with Microsoft'},
  ],
  storage: Himari::Storages::Filesystem.new('/var/lib/himari/data'),
)

use(
  Himari::Aws::SecretsmanagerSigningKeyProvider,
  secret_id: ENV.fetch('HIMARI_SIGNING_KEY_ARN'),
  group: nil,
  kid_prefix: 'asm1',
)

use(
  Himari::Middlewares::DynamicClients,
  scopes: SCOPES,
)
use(
  Himari::Middlewares::MetadataClients,
  scopes: SCOPES,
)

###

use(Himari::Middlewares::ClaimsRule, name: 'entra-id-initialize') do |context, decision|
  next decision.skip! unless context.initial?
  next decision.skip!("provider not in scope") unless context.provider == 'entra_id'

  init_claims = {
    sub: context.auth[:extra][:raw_info][:sub],
    name: context.auth[:extra][:raw_info][:preferred_username],
    preferred_username: context.auth[:extra][:raw_info][:preferred_username],
    roles: Array(context.auth[:extra][:raw_info][:roles]),
  }
  decision.initialize_claims!(**init_claims)
  decision.user_data[:provider] = 'entra_id'
  decision.user_data[:auth_time] = Time.now.to_i
  if context.auth[:credentials][:refresh_token]
    decision.refresh_info = {
      provider: 'entra_id',
      auth_time: decision.user_data[:auth_time],
      refresh_token: context.auth[:credentials][:refresh_token],
      init_claims:,
    }
  end
  decision.continue!
end

use(Himari::Middlewares::ClaimsRule, name: 'entra-id-revalidate') do |context, decision|
  next decision.skip! unless context.refresh?
  next decision.skip!("provider not in scope") unless context.refresh_info && context.refresh_info[:provider] == 'entra_id'

  HTTPX.wrap do |http|
    refresh = http.post("https://login.microsoftonline.com/#{tenant_id}/oauth2/v2.0/token", form: {
      grant_type: 'refresh_token',
      refresh_token: context.refresh_info.fetch(:refresh_token),
      client_id:,
      client_assertion: client_assertion.call,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    }).raise_for_status.json

    decision.initialize_claims!(**context.refresh_info.fetch(:init_claims))
    decision.user_data[:provider] = 'entra_id'
    decision.user_data[:auth_time] = context.refresh_info[:auth_time] || Time.now.to_i
    decision.refresh_info = {
      provider: 'entra_id',
      auth_time: context.refresh_info.fetch(:auth_time),
      init_claims: context.refresh_info.fetch(:init_claims),
      refresh_token: refresh['refresh_token'] || context.refresh_info.fetch(:refresh_token),
    }
    decision.continue!
  end
rescue HTTPX::HTTPError => e
  raise e unless [400, 401, 403].include?(e.status.to_i)

  decision.deny!("refresh failed: #{e.message}", suggest: :reauthenticate)
end

use(Himari::Middlewares::AuthenticationRule, name: 'allow-dev') do |context, decision|
  next decision.skip!("provider not in scope") unless context.provider == 'entra_id'

  # decision.deny!('test', user_facing_message: 'human test')
  decision.allow!
end

#### AUTHZ RULE omitted

run Himari::App
