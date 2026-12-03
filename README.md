# Messaging libraries

Reusable Rust and browser components for private conversations.

* `social-messaging` validates introductions, messages and receipt bounds.
* [social-messaging-postgres](crates/social-messaging-postgres) implements SQLx commands and supplies a starter schema. The embedding application owns identity, moderation and notification delivery.
* `mauri-protected-messaging` provides native and WebAssembly bindings around OpenMLS. The package name and approval domain remain stable for existing clients. Review the host integration before handling sensitive data.
* `@madmike/message-store` provides IndexedDB persistence. Import `messageStore` and pass a database name scoped to the application and account.

Pin the Git revision in Cargo and npm consumers. Use stable Rust 1.91 or later and run `cargo test --locked --manifest-path crates/<package-directory>/Cargo.toml` per crate. Run `npm ci && npm run build && npm test` for the browser package. Commit updated JavaScript and declarations with source changes so Git consumers need no build step.
