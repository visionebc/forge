-- 0.12.0: chat with ATLAS (owner: "a chat to talk to the main agent, the point of contact, that takes
-- care of things: open a research, escalate to another agent"). Additive only.
CREATE TABLE IF NOT EXISTS ai_chats (
    id          uuid PRIMARY KEY,
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title       text NOT NULL DEFAULT 'New chat',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ai_chats_user ON ai_chats(user_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS ai_chat_messages (
    id            bigserial PRIMARY KEY,
    chat_id       uuid NOT NULL REFERENCES ai_chats(id) ON DELETE CASCADE,
    role          text NOT NULL CHECK (role IN ('user', 'atlas')),
    body          text NOT NULL DEFAULT '',
    status        text NOT NULL DEFAULT 'done' CHECK (status IN ('pending', 'done', 'failed')),
    -- [{kind, args, state: proposed|done|failed|dismissed, auto, result, error}]
    actions       jsonb NOT NULL DEFAULT '[]',
    autonomy      text NOT NULL DEFAULT '',     -- chat autonomy in force when ATLAS answered
    provider_name text,
    model         text,
    duration_ms   integer,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ai_chat_messages_chat ON ai_chat_messages(chat_id, id);
