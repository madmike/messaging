# One-to-one messaging for PostgreSQL

Two Rust packages share the contact and messaging implementation across hosts. The [domain crate](../social-messaging/src/lib.rs) handles Unicode introductions, standard message validation, pair ordering and receipt bounds. This crate adds durable contact decisions, idempotent sends, paged history and private change streams.

## Using the commands

Provide a PostgreSQL pool with a SQLx runtime and an implementation of `Host`. Authenticate the user and bind the device to that user before invoking a command. Resolve the target through the product's visibility rules and apply request limits at the transport boundary.

| Operation | Guarantee |
|---|---|
| `request(host, pool, sender, device, target, body)` | Returns the original pending request on replay. The introduction is bounded to 150 Unicode scalars. A reciprocal request preserves the recipient's decision. |
| `accept(host, pool, recipient, id, decision)` | Passing true creates or retrieves the conversation. Passing false records a decline. Repeating the same decision returns the prior outcome. |
| `send(host, pool, sender, device, conversation, client_id, body)` | Returns after the message, both private events and notification work commit together. Retry with the same client ID and exact body. |
| `history(pool, user, conversation, after)` / `changes(pool, user, after)` | Pages contain up to 100 items and a decimal-string cursor. History checks membership, including on empty pages. The change stream contains identifiers for the authenticated user. |
| `receipts(pool, user, conversation, delivered, read)` | Monotone user-wide watermarks bounded by the last committed sequence. The client advances delivery after local persistence and read after display. |

The host's block lookup and notification enqueue both run on the supplied transaction. Use `storage::lock_users` before changing either user's block or privacy policy. Use `storage::emit` while those locks are held to put the policy change in each affected user's private stream. Keep notification delivery outside the transaction and use the outbox to recover from transport failures. Hosts without push can return `Ok(())` from the enqueue hook.

## Schema and compatibility

A new host applies [schema.sql](schema.sql) once inside a migration transaction. Add host-owned foreign keys to bind `messaging.users.user_id` to stable subjects and message/request `(sender, device_id)` to registered devices. The application database role needs access to the messaging tables and the chosen host hooks. Run schema installation with a migration role.

