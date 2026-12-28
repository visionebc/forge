-- 0.26.0: knowledge base ATLAS consults before it answers (RAG). Derived data: job `knowledge_index` rebuilds it.
CREATE TABLE knowledge (
    id        bigserial PRIMARY KEY,
    source    text NOT NULL,              -- doc | control | device | case | signature | cve
    ref       text NOT NULL,
    title     text NOT NULL,
    href      text NOT NULL,
    body      text NOT NULL,              -- redacted
    hash      text NOT NULL,
    model     text,                       -- embedding model of `embedding`
    embedding real[],                     -- NULL until the embedding provider answers
    tsv       tsvector GENERATED ALWAYS AS (to_tsvector('english', title || ' ' || body)) STORED,
    UNIQUE (source, ref)
);
CREATE INDEX knowledge_tsv ON knowledge USING gin(tsv);

-- [{title, href}]: the passages ATLAS was given for this answer, in the order it cites them.
ALTER TABLE ai_chat_messages ADD COLUMN sources jsonb NOT NULL DEFAULT '[]';
