export function messageStore(name) {
    let database = null;
    function db() {
        if (!database)
            database = new Promise((resolve, reject) => {
                const r = indexedDB.open(name, 1);
                r.onupgradeneeded = () => {
                    r.result.createObjectStore('records');
                };
                r.onsuccess = () => resolve(r.result);
                r.onerror = () => reject(r.error);
            });
        return database;
    }
    async function read(key) {
        const d = await db();
        return new Promise((resolve, reject) => {
            const t = d.transaction('records');
            const r = t.objectStore('records').get(key);
            r.onsuccess = () => resolve(r.result);
            r.onerror = () => reject(r.error);
        });
    }
    async function write(key, value) {
        const d = await db();
        return new Promise((resolve, reject) => {
            const t = d.transaction('records', 'readwrite');
            t.objectStore('records').put(value, key);
            t.oncomplete = () => resolve();
            t.onerror = () => reject(t.error);
            t.onabort = () => reject(t.error);
        });
    }
    async function remove(key) {
        const d = await db();
        return new Promise((resolve, reject) => {
            const t = d.transaction('records', 'readwrite');
            t.objectStore('records').delete(key);
            t.oncomplete = () => resolve();
            t.onerror = () => reject(t.error);
        });
    }
    async function prefix(start) {
        const d = await db();
        return new Promise((resolve, reject) => {
            const t = d.transaction('records');
            const r = t
                .objectStore('records')
                .getAll(IDBKeyRange.bound(start, start + '\uffff'));
            r.onsuccess = () => resolve(r.result);
            r.onerror = () => reject(r.error);
        });
    }
    async function queue(user, conversation, body) {
        const client_message_id = crypto.randomUUID();
        const item = {
            key: user + ':out:' + client_message_id,
            user,
            conversation,
            client_message_id,
            body,
        };
        await write(item.key, item);
        return item;
    }
    async function history(user, conversation) {
        const items = await prefix(user + ':message:' + conversation + ':');
        return items.sort((a, b) => Number(BigInt(a.seq) - BigInt(b.seq)));
    }
    async function sync(user, conversation, after, fetchPage) {
        const watermark = user + ':last:' + conversation;
        let cursor = after;
        for (;;) {
            const page = await fetchPage(cursor);
            const database = await db();
            await new Promise((resolve, reject) => {
                const transaction = database.transaction('records', 'readwrite');
                const records = transaction.objectStore('records');
                for (const item of page.items)
                    records.put(item, user + ':message:' + conversation + ':' + item.seq);
                const current = records.get(watermark);
                current.onsuccess = () => {
                    if (BigInt(current.result ?? '0') < BigInt(page.next_cursor))
                        records.put(page.next_cursor, watermark);
                };
                transaction.oncomplete = () => resolve();
                transaction.onerror = transaction.onabort = () => reject(transaction.error);
            });
            cursor = page.next_cursor;
            if (!page.has_more)
                return cursor;
        }
    }
    return { db, read, write, remove, prefix, queue, sync, history };
}
