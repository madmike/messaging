import test from 'node:test';
import assert from 'node:assert/strict';
import { messageStore } from './dist/message-store.js';

test('constructing a store does not require a browser until first use', () => {
  const store = messageStore('test');
  for (const key of ['read','write','remove','prefix','queue','sync','history'])
    assert.equal(typeof store[key], 'function');
});
