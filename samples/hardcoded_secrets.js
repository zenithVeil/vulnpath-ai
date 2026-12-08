// Intentionally vulnerable hardcoded secrets sample.
// Synthetic fixtures for scanner demos only — not real credentials.

const config = {
  databaseUser: 'demo_user_only',
  databasePassword: 'EXAMPLE_ONLY_not_a_real_password',
  apiKey: 'example-only-not-a-real-api-key',
  jwtSecret: 'example-only-jwt-value-for-tests',
  awsAccessKeyId: 'example-only-access-key-not-real',
  awsSecretAccessKey: 'example-only-secret-key-not-real',
};

module.exports = config;
