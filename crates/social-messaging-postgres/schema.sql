-- Baseline for a new host. Apply once in a migration transaction.
-- The host binds messaging.users to its principals and authenticates devices.
CREATE SCHEMA messaging;

CREATE TABLE messaging.users (
    user_id uuid PRIMARY KEY,
    allow_requests boolean NOT NULL DEFAULT true,
    event_seq bigint NOT NULL DEFAULT 0
);

CREATE TABLE messaging.conversations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    lo uuid NOT NULL REFERENCES messaging.users,
    hi uuid NOT NULL REFERENCES messaging.users,
    mode text NOT NULL DEFAULT 'standard' CHECK (mode = 'standard'),
    last_seq bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (lo, hi, mode),
    CHECK (lo < hi)
);

CREATE TABLE messaging.requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    sender uuid NOT NULL REFERENCES messaging.users,
    recipient uuid NOT NULL REFERENCES messaging.users,
    lo uuid GENERATED ALWAYS AS (least(sender, recipient)) STORED,
    hi uuid GENERATED ALWAYS AS (greatest(sender, recipient)) STORED,
    mode text NOT NULL DEFAULT 'standard' CHECK (mode = 'standard'),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'declined')),
    created_at timestamptz NOT NULL DEFAULT now(),
    kind text NOT NULL DEFAULT 'request' CHECK (kind = 'request'),
    body text NOT NULL DEFAULT '' CHECK (char_length(body) <= 150),
    device_id uuid,
    UNIQUE (lo, hi, mode),
    CHECK (sender <> recipient)
);

CREATE TABLE messaging.messages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    conversation_id uuid NOT NULL REFERENCES messaging.conversations,
    seq bigint NOT NULL,
    sender uuid NOT NULL REFERENCES messaging.users,
    device_id uuid NOT NULL,
    client_message_id uuid NOT NULL,
    body text NOT NULL CHECK (octet_length(body) <= 16384 AND length(btrim(body)) > 0),
    kind text NOT NULL DEFAULT 'message' CHECK (kind IN ('message', 'request')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (conversation_id, seq),
    UNIQUE (conversation_id, sender, client_message_id)
);

CREATE TABLE messaging.receipts (
    conversation_id uuid NOT NULL REFERENCES messaging.conversations,
    user_id uuid NOT NULL REFERENCES messaging.users,
    delivered_seq bigint NOT NULL DEFAULT 0,
    read_seq bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (conversation_id, user_id),
    CHECK (0 <= read_seq AND read_seq <= delivered_seq)
);

CREATE TABLE messaging.events (
    user_id uuid NOT NULL REFERENCES messaging.users,
    seq bigint NOT NULL,
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, seq)
);

CREATE TABLE messaging.outbox (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL,
    seq bigint NOT NULL,
    sent_at timestamptz,
    attempts integer NOT NULL DEFAULT 0,
    UNIQUE (user_id, seq),
    FOREIGN KEY (user_id, seq) REFERENCES messaging.events
);
CREATE INDEX messaging_outbox_pending ON messaging.outbox(seq) WHERE sent_at IS NULL;
