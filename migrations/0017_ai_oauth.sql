-- An AI gateway that issues short-lived tokens (OAuth 2.0 client credentials): api_key_enc then holds the client secret.
ALTER TABLE ai_providers
    ADD COLUMN token_url text,
    ADD COLUMN client_id text,
    ADD COLUMN scope     text;
