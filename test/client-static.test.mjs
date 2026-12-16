import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

/**
 * Execute the browser factory without rendering. This catches broken exports,
 * slot mismatches, and missing translations without inventing a fake DOM.
 */
test('the client factory registers the composer trigger and settings page with complete locales', async () => {
  const source = await readFile(new URL('../client.js', import.meta.url), 'utf8')
  const previousWindow = globalThis.window
  const previousDocument = globalThis.document
  let definition
  globalThis.window = { __ModuleLoader__: { load(value) { definition = value } } }
  globalThis.document = {
    createElement() {
      return { setAttribute() {}, textContent: '', remove() {} }
    },
    head: { appendChild() {} },
  }
  try {
    new Function('window', source)(globalThis.window)
    assert.equal(definition.id, 'dsh-pve-access')
    const react = {
      createElement() {},
      useCallback(fn) { return fn },
      useEffect() {},
      useMemo(fn) { return fn() },
      useRef(value) { return { current: value } },
      useState(value) { return [value, () => {}] },
    }
    const dictionaries = {}
    const slots = []
    const mod = definition.factory((name) => name === 'react' ? react : {})
    mod.apply({
      effect(fn) { return fn() },
      locale: {
        register(_ns, locale, dict) { dictionaries[locale] = dict; return () => {} },
        bind() { return (key) => key },
      },
      slots: {
        inject(_key, callback) { return callback() },
        register(options) { slots.push({ name: options.name, id: options.id, order: options.order }); return () => {} },
      },
    })
    assert.deepEqual(slots, [
      { name: 'conversation.input.left', id: 'pve-access', order: 50 },
      { name: 'settings.section', id: 'pve-access', order: 40 },
    ])
    assert.ok(!slots.some((slot) => slot.name === 'conversation.composer.dock'))
    assert.match(source, /\.dsh-pve-access\.pve-popover\s*\{/)
    assert.match(source, /\.dsh-pve-access\.pve-trigger-wrap\s*\{/)
    assert.doesNotMatch(source, /\.dsh-pve-access \.pve-popover\s*\{/)

    const zhKeys = Object.keys(dictionaries.zh)
    const enKeys = Object.keys(dictionaries.en)
    assert.deepEqual(zhKeys.sort(), enKeys.sort())
    const literalKeys = new Set()
    for (const match of source.matchAll(/\bt\((['"])([^'"]+)\1/g)) literalKeys.add(match[2])
    for (const locale of ['zh', 'en']) {
      const missing = [...literalKeys].filter((key) => !(key in dictionaries[locale]))
      assert.deepEqual(missing, [], `${locale} is missing literal keys`)
      for (const key of [
        'tab.status', 'tab.grants', 'tab.connection',
        'level.read', 'level.operate', 'level.manage',
        'grant.level.readHint', 'grant.level.operateHint', 'grant.level.manageHint',
        'statusValue.online', 'statusValue.offline', 'statusValue.running', 'statusValue.stopped',
        'statusValue.paused', 'statusValue.available', 'statusValue.unavailable', 'statusValue.unknown',
      ]) {
        assert.ok(key in dictionaries[locale], `${locale} is missing ${key}`)
      }
    }
  } finally {
    if (previousWindow === undefined) delete globalThis.window
    else globalThis.window = previousWindow
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
  }
})
