'use strict';

/**
 * Node 自检脚本（浏览器自检见 tests.html）。
 * 运行：node test-node.js
 */

const assert = require('node:assert/strict');
const { encrypt, decrypt, CipherError } = require('./cipher.js');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (error) {
    failed++;
    console.error(`  ✗ ${name}`);
    console.error(error && error.stack ? error.stack : error);
  }
}

function eq(actual, expected) {
  assert.strictEqual(actual, expected);
}

function throwsCipher(fn, needle) {
  assert.throws(fn, (error) => {
    if (!(error instanceof CipherError)) return false;
    return !needle || error.message.includes(needle);
  });
}

console.log('\n已知向量');
test('数字 0', () => eq(encrypt('0'), '莉莉最棒啦'));
test('数字 3', () => eq(encrypt('3'), '萝莉最最啦'));
test('数字 5', () => eq(encrypt('5'), '莉莉最棒啦~'));
test('数字 9', () => eq(encrypt('9'), '萝莉最棒棒~'));
test('大写 A', () => eq(encrypt('A'), '莉莉天下第一'));
test('大写 C', () => eq(encrypt('C'), '萝莉莉下第一'));
test('大写 G', () => eq(encrypt('G'), '莉莉天下第一~'));
test('大写 M', () => eq(encrypt('M'), '莉莉天下第一！'));
test('大写 S', () => eq(encrypt('S'), '莉莉天下第一~！'));
test('大写 Y', () => eq(encrypt('Y'), '莉莉天下第一~~！'));
test('大写 Z', () => eq(encrypt('Z'), '萝萝天下第一~~！'));
test('小写 a', () => eq(encrypt('a'), '莉莉世界第一'));
test('小写 c', () => eq(encrypt('c'), '萝莉莉界第一'));
test('小写 z', () => eq(encrypt('z'), '萝萝世界第一~~！'));
test('转义 ~', () => eq(encrypt('~'), '萝莉！'));
test('转义 ！', () => eq(encrypt('！'), '好耶！'));
test('中文“中”', () =>
  eq(encrypt('中'), '萝莉是白雪乃爱鞍马小春鞍马小春国见菜子鹰仓杏玲'));
test('空格', () =>
  eq(encrypt(' '), '萝莉是鞍马小春鞍马小春鞍马小春鹰仓杏玲白雪乃爱'));
test('Unicode 12235（0-based）', () =>
  eq(
    encrypt(String.fromCodePoint(12235)),
    '萝莉是国见菜子白雪乃爱白雪乃爱鹰仓杏玲渡边雏见'
  ));

console.log('\n解密与往返');
test('解密数字 9', () => eq(decrypt('萝莉最棒棒~'), '9'));
test('解密大写 Y', () => eq(decrypt('莉莉天下第一~~！'), 'Y'));
test('解密转义', () => eq(decrypt('萝莉！好耶！'), '~！'));
test('往返中文', () => eq(decrypt(encrypt('萝莉最棒啦')), '萝莉最棒啦'));
test('往返混合文本', () =>
  eq(decrypt(encrypt('A1中~！ a')), 'A1中~！ a'));
test('空字符串', () => {
  eq(encrypt(''), '');
  eq(decrypt(''), '');
});
test('解密忽略密文空白', () =>
  eq(decrypt(' 莉莉最棒啦~\n'), '5'));

console.log('\n非法输入');
test('拒绝 emoji', () => throwsCipher(() => encrypt('😀'), '非 BMP'));
test('拒绝孤立代理项', () =>
  throwsCipher(() => encrypt('\uD800'), '代理项'));
test('拒绝数字基本串', () =>
  throwsCipher(() => decrypt('萝莉最棒啦'), '数字块'));
test('拒绝数字后过多 ~', () =>
  throwsCipher(() => decrypt('莉莉最棒啦~~'), '过多'));
test('拒绝不完整 ~~', () =>
  throwsCipher(() => decrypt('莉莉天下第一~~'), '非法标记'));
test('拒绝不完整名字块', () =>
  throwsCipher(() => decrypt('萝莉是'), '名字块不完整'));
test('拒绝非 BMP 码', () =>
  throwsCipher(
    () => decrypt('萝莉是风又音里渡边雏见渡边雏见鹰仓杏玲风又音里'),
    'BMP'
  ));
test('拒绝代理项码', () =>
  throwsCipher(
    () => decrypt('萝莉是渡边雏见渡边雏见白雪乃爱丹花伊吹风又音里'),
    'BMP'
  ));
test('拒绝未知字符', () => throwsCipher(() => decrypt('abc'), '无法识别'));
test('拒绝不完整“好耶”', () => throwsCipher(() => decrypt('好'), '好耶'));

console.log('\n密钥模式');
test('密钥 A+A', () =>
  eq(encrypt('A', 'A'), '萝莉是鞍马小春鞍马小春国见菜子鹰仓杏玲鞍马小春'));
test('密钥 中+a', () =>
  eq(encrypt('中', 'a'), '萝莉是白雪乃爱鞍马小春国见菜子国见菜子鞍马小春'));
test('密钥取模（！+！）', () =>
  eq(encrypt('！', '！'), '萝莉是风又音里渡边雏见鞍马小春白雪乃爱风又音里'));
test('密钥代理项数字（U+D7BF + A）', () => {
  const plain = '\uD7BF';
  const cipher = '萝莉是渡边雏见渡边雏见白雪乃爱丹花伊吹风又音里';
  eq(encrypt(plain, 'A'), cipher);
  eq(decrypt(cipher, 'A'), plain);
});
test('密钥预设（朝武芳乃）', () =>
  eq(decrypt(encrypt('A1中~！', '朝武芳乃'), '朝武芳乃'), 'A1中~！'));
test('密钥循环（ABC + AB）', () =>
  eq(decrypt(encrypt('ABC', 'AB'), 'AB'), 'ABC'));
test('密钥长于明文（A + XYZ）', () =>
  eq(decrypt(encrypt('A', 'XYZ'), 'XYZ'), 'A'));
test('空密钥 = 原版', () => {
  eq(encrypt('A', ''), '莉莉天下第一');
  eq(decrypt('莉莉天下第一', ''), 'A');
});
test('密钥解密', () =>
  eq(decrypt('萝莉是鞍马小春鞍马小春国见菜子鹰仓杏玲鞍马小春', 'A'), 'A'));
test('拒绝非 BMP 密钥', () =>
  throwsCipher(() => encrypt('A', '😀'), 'BMP'));
test('拒绝代理项密钥', () =>
  throwsCipher(() => encrypt('A', '\uD800'), 'BMP'));
test('拒绝非密钥模式密文', () =>
  throwsCipher(() => decrypt('莉莉最棒啦', 'A'), '密钥模式'));
test('拒绝密钥模式数字超过 65535', () =>
  throwsCipher(
    () => decrypt('萝莉是谷仓芽瑠鞍马小春鞍马小春鞍马小春鞍马小春', 'A'),
    'BMP'
  ));
test('错误密钥产生代理项时报错', () =>
  throwsCipher(
    () => decrypt('萝莉是鞍马小春鞍马小春鞍马小春鞍马小春鞍马小春', '\u2800'),
    '密钥'
  ));

console.log('\n全量 BMP 往返 + 碰撞检查');
test('原版：63,488 个 BMP 标量全部往返且无碰撞', () => {
  const seen = new Map();
  let count = 0;

  for (let cp = 0; cp <= 0xffff; cp++) {
    // BMP 中的代理项不是合法标量，单独测试其被拒绝。
    if (cp >= 0xd800 && cp <= 0xdfff) continue;

    const ch = String.fromCodePoint(cp);
    const enc = encrypt(ch);

    assert.strictEqual(
      seen.has(enc),
      false,
      `名字块碰撞：U+${cp.toString(16)} 与 ${seen.get(enc)}`
    );
    seen.set(enc, `U+${cp.toString(16)}`);

    assert.strictEqual(decrypt(enc), ch, `往返失败：U+${cp.toString(16)}`);
    count++;
  }

  // 全量循环本身已经覆盖数字、字母和两个转义，所以这里的 map 已包含所有类别；
  // size === count 即说明没有任何两个不同明文字符映射到同一个密文。
  assert.strictEqual(count, 63488);
  assert.strictEqual(seen.size, 63488);
  console.log(`      原版：已检查 ${count} 个 BMP 标量，映射表共 ${seen.size} 个唯一码字`);
});

test('密钥模式（key=A）：63,488 个 BMP 标量全部往返且无碰撞', () => {
  const seen = new Map();
  let count = 0;

  for (let cp = 0; cp <= 0xffff; cp++) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;

    const ch = String.fromCodePoint(cp);
    const enc = encrypt(ch, 'A');

    assert.strictEqual(
      seen.has(enc),
      false,
      `密钥模式碰撞：U+${cp.toString(16)} 与 ${seen.get(enc)}`
    );
    seen.set(enc, `U+${cp.toString(16)}`);

    assert.strictEqual(decrypt(enc, 'A'), ch, `密钥模式往返失败：U+${cp.toString(16)}`);
    count++;
  }

  assert.strictEqual(count, 63488);
  assert.strictEqual(seen.size, 63488);
  console.log(`      密钥模式：已检查 ${count} 个 BMP 标量，映射表共 ${seen.size} 个唯一码字`);
});

console.log('');
if (failed > 0) {
  console.error(`结果：通过 ${passed}，失败 ${failed}`);
  process.exit(1);
} else {
  console.log(`结果：全部通过（${passed} 项）`);
}
