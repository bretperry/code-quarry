CREATE EXTENSION IF NOT EXISTS vector;

-- one row per indexed file; sha256 lets ingest skip unchanged files
CREATE TABLE IF NOT EXISTS files (
    repo   text NOT NULL,
    path   text NOT NULL,
    sha256 text NOT NULL,
    PRIMARY KEY (repo, path)
);

-- one row per function/method; vector(384) matches BAAI/bge-small-en-v1.5
CREATE TABLE IF NOT EXISTS chunks (
    id         bigserial PRIMARY KEY,
    repo       text NOT NULL,
    path       text NOT NULL,
    symbol     text NOT NULL,
    kind       text NOT NULL,
    lang       text NOT NULL,
    start_line int  NOT NULL,
    end_line   int  NOT NULL,
    content    text NOT NULL,
    embedding  vector(384) NOT NULL
);

CREATE INDEX IF NOT EXISTS chunks_file_idx ON chunks (repo, path);
CREATE INDEX IF NOT EXISTS chunks_embedding_idx
    ON chunks USING hnsw (embedding vector_cosine_ops);
