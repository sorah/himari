# frozen_string_literal: true

require 'spec_helper'
require 'rack/builder'
require 'himari/middlewares/config'
require 'himari/middlewares/claims_rule'
require 'himari/storages/memory'

RSpec.describe 'App omniauth callback' do
  include Rack::Test::Methods

  let(:app) do
    Rack::Builder.new do
      use Himari::Middlewares::Config, issuer: 'https://test.invalid', storage: Himari::Storages::Memory.new, log_level: Logger::FATAL
      use(Himari::Middlewares::ClaimsRule, name: 'deny') { |_context, decision| decision.deny! }
      run Himari::App
    end
  end

  it "answers 401 when a claims rule denies" do
    get '/auth/developer/callback', {}, {'omniauth.auth' => {provider: 'developer', uid: 'user'}}
    expect(last_response.status).to eq(401)
  end
end
