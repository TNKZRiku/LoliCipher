/*!
 * 萝莉加密器 · Loli Cipher
 * 数字 / 大小写字母 / 其他 BMP 字符 的可逆趣味编码。
 * 可选密钥模式：所有字符按 Unicode 与密钥逐字符相加（mod 65536）。
 *
 * 仅供娱乐：这是替换/编码，不是密码学意义上的安全加密。
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.LoliCipher = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const MOD = 65536;

  // 三个基本串
  const DIGIT_BASE = '萝莉最棒啦'; // 5 字，对应数字 0~9
  const UPPER_BASE = '萝莉天下第一'; // 6 字，对应 A~Z
  const LOWER_BASE = '萝莉世界第一'; // 6 字，对应 a~z

  // 0-based（已确认以“按顺序对应数字 0~9”的文字为准）：
  // 0 = 鞍马小春 … 9 = 丹花伊吹。
  // 因此 Unicode 12235（U+2FCB）的密文是
  //   萝莉是国见菜子白雪乃爱白雪乃爱鹰仓杏玲渡边雏见
  // 而不是原始描述里那串按 1-based 手写的名字。
  const NAMES = [
    '鞍马小春', // 0
    '国见菜子', // 1
    '白雪乃爱', // 2
    '鹰仓杏玲', // 3
    '鹰仓杏璃', // 4
    '渡边雏见', // 5
    '风又音里', // 6
    '谷仓芽瑠', // 7
    '空崎日奈', // 8
    '丹花伊吹', // 9
  ];

  // 大写 / 小写每 6 个字母一圈，圈数标记依次为：
  // 第 0 圈无标记，第 1 圈 ~，第 2 圈 ！，第 3 圈 ~！，第 4 圈 ~~！
  const MARKERS = ['', '~', '！', '~！', '~~！'];

  const NAME_PREFIX = '萝莉是';
  const TILDE_ESCAPE = '萝莉！'; // 明文 ~ 的密文
  const BANG_ESCAPE = '好耶！'; // 明文 ！ 的密文

  const NAME_TO_DIGIT = new Map(NAMES.map((name, digit) => [name, digit]));

  /**
   * 把 base 的第 pos 位换成前一位；pos=0 时复制第 2 位。
   * 例：萝莉最棒啦 + pos 0 -> 莉莉最棒啦
   *     萝莉最棒啦 + pos 3 -> 萝莉最最啦
   */
  function replacedAt(base, pos) {
    const chars = Array.from(base);
    chars[pos] = pos === 0 ? chars[1] : chars[pos - 1];
    return chars.join('');
  }

  const DIGIT_PATTERNS = [0, 1, 2, 3, 4].map((pos) => replacedAt(DIGIT_BASE, pos));
  const UPPER_PATTERNS = [0, 1, 2, 3, 4, 5].map((pos) => replacedAt(UPPER_BASE, pos));
  const LOWER_PATTERNS = [0, 1, 2, 3, 4, 5].map((pos) => replacedAt(LOWER_BASE, pos));

  const DIGIT_PATTERN_TO_POS = new Map(DIGIT_PATTERNS.map((pattern, pos) => [pattern, pos]));
  const UPPER_PATTERN_TO_POS = new Map(UPPER_PATTERNS.map((pattern, pos) => [pattern, pos]));
  const LOWER_PATTERN_TO_POS = new Map(LOWER_PATTERNS.map((pattern, pos) => [pattern, pos]));

  class CipherError extends Error {
    constructor(message, position, field) {
      super(message);
      this.name = 'CipherError';
      this.position = typeof position === 'number' ? position : 0;
      this.field = field === 'key' ? 'key' : 'text';
    }
  }

  /** BMP 标量值：0~0xFFFF 且不是 UTF-16 代理项。 */
  function isBmpScalar(codePoint) {
    return (
      Number.isInteger(codePoint) &&
      codePoint >= 0 &&
      codePoint <= 0xffff &&
      !(codePoint >= 0xd800 && codePoint <= 0xdfff)
    );
  }

  /** 数字 0~9：位置 = d % 5，末尾补 floor(d / 5) 个 ~。 */
  function encodeDigit(digit) {
    const pos = digit % 5;
    const tildes = Math.floor(digit / 5);
    return DIGIT_PATTERNS[pos] + '~'.repeat(tildes);
  }

  /** 大写字母：A=0 … Z=25，每 6 个一圈。 */
  function encodeUpper(index) {
    return UPPER_PATTERNS[index % 6] + MARKERS[Math.floor(index / 6)];
  }

  /** 小写字母：a=0 … z=25，每 6 个一圈。 */
  function encodeLower(index) {
    return LOWER_PATTERNS[index % 6] + MARKERS[Math.floor(index / 6)];
  }

  /** 把 0~65535 的数字写成 5 位十进制，再转成 5 个名字。 */
  function encodeNameNumber(number) {
    const digits = String(number).padStart(5, '0');
    let out = NAME_PREFIX;
    for (let i = 0; i < 5; i++) {
      out += NAMES[Number(digits[i])];
    }
    return out;
  }

  /** 其他 BMP 字符：萝莉是 + 5 个名字（十进制补足 5 位）。 */
  function encodeOther(codePoint) {
    return encodeNameNumber(codePoint);
  }

  /**
   * 密钥规范化：每个字符 → 0~65535 的 BMP 码；空密钥返回 null（原版模式）。
   * 非 BMP / 代理项会抛 field='key' 的 CipherError。
   */
  function normalizeKey(key) {
    if (key === undefined || key === null) return null;
    if (typeof key !== 'string') {
      // @@UI_TEXT@@
      throw new TypeError('key 需要字符串');
    }
    if (key === '') return null;

    const chars = Array.from(key);
    const numbers = [];

    for (let i = 0; i < chars.length; i++) {
      const cp = chars[i].codePointAt(0);
      if (!isBmpScalar(cp)) {
        // @@UI_TEXT@@
        throw new CipherError('密钥只支持 BMP 字符（U+0000–U+FFFF，且不能是代理项）', i, 'key');
      }
      numbers.push(cp);
    }

    return numbers;
  }

  /** 校验明文字符是 BMP 标量，并返回码点。 */
  function assertBmpChar(ch, index) {
    const cp = ch.codePointAt(0);
    if (cp > 0xffff) {
      // @@UI_TEXT@@
      throw new CipherError(`不支持非 BMP 字符（U+${cp.toString(16).toUpperCase()}），请改用 BMP 范围内的字符`, index);
    }
    if (cp >= 0xd800 && cp <= 0xdfff) {
      // @@UI_TEXT@@
      throw new CipherError('不支持孤立的 UTF-16 代理项', index);
    }
    return cp;
  }

  function fail(message, position) {
    throw new CipherError(message, position);
  }

  /**
   * 从 s[i] 开始读一个名字块：萝莉是 + 5 个名字，返回 0~99999 的数字和下一个位置。
   * 只负责解析，不判断这个数字是不是合法字符（原版/密钥模式各自的校验不同）。
   */
  function readNameNumber(s, i) {
    if (i + 23 > s.length) {
      // @@UI_TEXT@@
      fail('名字块不完整：需要“萝莉是”加 5 个名字，共 23 个字符', i);
    }
    if (!s.startsWith(NAME_PREFIX, i)) {
      // @@UI_TEXT@@
      fail('名字块必须以“萝莉是”开头', i);
    }

    let digits = '';
    for (let j = 0; j < 5; j++) {
      const start = i + NAME_PREFIX.length + j * 4;
      const name = s.slice(start, start + 4);
      const digit = NAME_TO_DIGIT.get(name);
      if (digit === undefined) {
        // @@UI_TEXT@@
        fail(`第 ${j + 1} 个名字无法识别：“${name}”`, start);
      }
      digits += digit;
    }

    return { number: parseInt(digits, 10), next: i + 23 };
  }

  /** 密钥模式加密：所有字符统一按 Unicode 与密钥逐字相加，mod 65536。 */
  function encryptWithKey(text, keyNumbers) {
    const out = [];
    let index = 0;
    const keyLength = keyNumbers.length;

    for (const ch of text) {
      const cp = assertBmpChar(ch, index);
      const keyNumber = keyNumbers[index % keyLength];
      out.push(encodeNameNumber((cp + keyNumber) % MOD));
      index++;
    }

    return out.join('');
  }

  /** 密钥模式解密：先还原 5 位数字，减密钥，再校验结果是不是合法 BMP 字符。 */
  function decryptWithKey(cipher, keyNumbers) {
    const s = cipher.replace(/\s+/g, '');
    const out = [];
    const n = s.length;
    const keyLength = keyNumbers.length;
    let i = 0;
    let block = 0;

    while (i < n) {
      if (!s.startsWith(NAME_PREFIX, i)) {
        // @@UI_TEXT@@
        fail('密钥模式密文应以“萝莉是”开头', i);
      }

      const { number, next } = readNameNumber(s, i);
      if (number > 0xffff) {
        // @@UI_TEXT@@
        fail('密钥模式密文的数字超出 BMP 范围（0–65535）', i);
      }

      const keyNumber = keyNumbers[block % keyLength];
      const plainCode = (number - keyNumber + MOD) % MOD;
      if (!isBmpScalar(plainCode)) {
        // @@UI_TEXT@@
        fail('密钥不正确，或密文不是有效的密钥模式密文', i);
      }

      out.push(String.fromCodePoint(plainCode));
      i = next;
      block++;
    }

    return out.join('');
  }

  /**
   * 加密。key 省略/空字符串 = 原版萝莉加密；非空 = 密钥模式。
   * @param {string} text 明文（仅支持 BMP 字符）
   * @param {string} [key] 可选密钥
   * @returns {string} 密文
   */
  function encrypt(text, key) {
    if (typeof text !== 'string') {
      // @@UI_TEXT@@
      throw new TypeError('encrypt() 需要字符串参数');
    }

    const keyNumbers = normalizeKey(key);
    if (keyNumbers) return encryptWithKey(text, keyNumbers);

    const out = [];
    let charIndex = 0;

    for (const ch of text) {
      const cp = assertBmpChar(ch, charIndex);

      if (ch === '~') {
        out.push(TILDE_ESCAPE);
      } else if (ch === '！') {
        out.push(BANG_ESCAPE);
      } else if (cp >= 0x30 && cp <= 0x39) {
        out.push(encodeDigit(cp - 0x30));
      } else if (cp >= 0x41 && cp <= 0x5a) {
        out.push(encodeUpper(cp - 0x41));
      } else if (cp >= 0x61 && cp <= 0x7a) {
        out.push(encodeLower(cp - 0x61));
      } else {
        out.push(encodeOther(cp));
      }

      charIndex++;
    }

    return out.join('');
  }

  /**
   * 解密。key 省略/空字符串 = 原版萝莉解密；非空 = 密钥模式。
   * 合法密文本身不含空白字符；为了粘贴方便，会忽略输入中的空白。
   * @param {string} cipher 密文
   * @param {string} [key] 可选密钥
   * @returns {string} 明文
   */
  function decrypt(cipher, key) {
    if (typeof cipher !== 'string') {
      // @@UI_TEXT@@
      throw new TypeError('decrypt() 需要字符串参数');
    }

    const keyNumbers = normalizeKey(key);
    if (keyNumbers) return decryptWithKey(cipher, keyNumbers);

    const s = cipher.replace(/\s+/g, '');
    const out = [];
    const n = s.length;
    let i = 0;

    while (i < n) {
      const ch = s[i];

      // 1) 明文“！”的转义：好耶！
      if (ch === '好') {
        if (s.startsWith(BANG_ESCAPE, i)) {
          out.push('！');
          i += BANG_ESCAPE.length;
          continue;
        }
        // @@UI_TEXT@@
        fail('以“好”开头的片段不是完整的“好耶！”转义', i);
      }

      // 2) 名字块：萝莉是 + 5 个名字，共 23 字
      if (s.startsWith(NAME_PREFIX, i)) {
        const { number, next } = readNameNumber(s, i);
        if (!isBmpScalar(number)) {
          // @@UI_TEXT@@
          fail(`Unicode 码 ${number} 不是合法的 BMP 字符`, i);
        }
        out.push(String.fromCodePoint(number));
        i = next;
        continue;
      }

      // 3) 明文“~”的转义：萝莉！
      if (s.startsWith(TILDE_ESCAPE, i)) {
        out.push('~');
        i += TILDE_ESCAPE.length;
        continue;
      }

      // 4) 数字 / 大写 / 小写
      if (ch === '萝' || ch === '莉') {
        const third = s[i + 2];
        let category = null;

        if (third === '最') {
          category = 'digit';
        } else if (third === '天') {
          category = 'upper';
        } else if (third === '世') {
          category = 'lower';
        } else if (third === '莉') {
          // 位置 2 的特例：第 3 字都是“莉”，用第 4 字区分。
          const fourth = s[i + 3];
          if (fourth === '棒') category = 'digit';
          else if (fourth === '下') category = 'upper';
          else if (fourth === '界') category = 'lower';
          else {
            // @@UI_TEXT@@
            fail(`无法识别的码字第 4 个字符：“${fourth === undefined ? '（结尾）' : fourth}”`, i + 3);
          }
        } else {
          // @@UI_TEXT@@
          fail(`无法识别的码字第 3 个字符：“${third === undefined ? '（结尾）' : third}”`, i + 2);
        }

        if (category === 'digit') {
          const chunk = s.slice(i, i + 5);
          const pos = DIGIT_PATTERN_TO_POS.get(chunk);
          if (pos === undefined) {
            // @@UI_TEXT@@
            fail(`无法识别的数字块：“${chunk}”`, i);
          }

          i += 5;
          let tildes = 0;
          while (s[i] === '~') {
            tildes++;
            i++;
          }
          if (tildes > 1) {
            // @@UI_TEXT@@
            fail('数字块后的“~”过多：0~9 最多只有 1 个', i - tildes);
          }

          out.push(String(pos + 5 * tildes));
          continue;
        }

        const isUpper = category === 'upper';
        const patternMap = isUpper ? UPPER_PATTERN_TO_POS : LOWER_PATTERN_TO_POS;
        const label = isUpper ? '大写' : '小写';
        const chunk = s.slice(i, i + 6);
        const pos = patternMap.get(chunk);
        if (pos === undefined) {
          // @@UI_TEXT@@
          fail(`无法识别的${label}字母块：“${chunk}”`, i);
        }

        i += 6;
        const markerStart = i;
        let cycle = 0;

        if (s[i] === '~') {
          if (s[i + 1] === '~' && s[i + 2] === '！') {
            cycle = 4;
            i += 3;
          } else if (s[i + 1] === '！') {
            cycle = 3;
            i += 2;
          } else if (s[i + 1] === '~') {
            // @@UI_TEXT@@
            fail('非法标记：“~~”后面缺少“！”', i);
          } else {
            cycle = 1;
            i += 1;
          }
        } else if (s[i] === '！') {
          cycle = 2;
          i += 1;
        }

        const index = cycle * 6 + pos;
        if (index > 25) {
          // @@UI_TEXT@@
          fail(`字母序号 ${index} 超出 A~Z / a~z 范围（标记与位置不匹配）`, markerStart);
        }

        out.push(String.fromCharCode((isUpper ? 0x41 : 0x61) + index));
        continue;
      }

      // @@UI_TEXT@@
      fail(`无法识别的字符：“${ch}”`, i);
    }

    return out.join('');
  }

  return {
    encrypt,
    decrypt,
    CipherError,
    NAMES,
    DIGIT_PATTERNS,
    UPPER_PATTERNS,
    LOWER_PATTERNS,
    MARKERS,
  };
});
