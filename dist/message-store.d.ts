export declare function messageStore(name: string): {
    db: () => Promise<IDBDatabase>;
    read: <T>(key: string) => Promise<T | undefined>;
    write: (key: string, value: unknown) => Promise<void>;
    remove: (key: string) => Promise<void>;
    prefix: <T>(start: string) => Promise<T[]>;
    queue: (user: string, conversation: string, body: string) => Promise<{
        key: string;
        user: string;
        conversation: string;
        client_message_id: `${string}-${string}-${string}-${string}-${string}`;
        body: string;
    }>;
    sync: <T extends {
        seq: string;
    }>(user: string, conversation: string, after: string, fetchPage: (cursor: string) => Promise<{
        items: T[];
        next_cursor: string;
        has_more: boolean;
    }>) => Promise<string>;
    history: <T extends {
        seq: string;
    }>(user: string, conversation: string) => Promise<T[]>;
};
