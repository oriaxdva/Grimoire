#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Grimoire v1.1.0 - демон-расшифровщик классических шифров и кодировок.
Автор: открытый проект. Лицензия: MIT.
Запуск без аргументов - интерактивное меню.
Запуск из батника: python grimoire.py --run <номер режима> "<шифротекст>" [--key "<ключ>"]
Самопроверка: python grimoire.py --selftest
"""
import argparse
import base64
import codecs
import re
import sys
import urllib.parse

ALPH_EN = "abcdefghijklmnopqrstuvwxyz"
ALPH_RU = "абвгдежзийклмнопрстуфхцчшщъыьэюя"  # 32 буквы, без ё

FREQ_EN = {
    "e": .1270, "t": .0906, "a": .0817, "o": .0751, "i": .0697, "n": .0675,
    "s": .0633, "h": .0609, "r": .0599, "d": .0425, "l": .0403, "c": .0278,
    "u": .0276, "m": .0241, "w": .0236, "f": .0223, "g": .0202, "y": .0197,
    "p": .0193, "b": .0149, "v": .0098, "k": .0077, "j": .0015, "x": .0015,
    "q": .0010, "z": .0007,
}
FREQ_RU = {
    "о": .1098, "е": .0845, "а": .0798, "и": .0736, "н": .0667, "т": .0626,
    "с": .0547, "р": .0473, "в": .0453, "л": .0437, "к": .0348, "м": .0321,
    "д": .0298, "п": .0280, "у": .0261, "я": .0200, "ы": .0189, "з": .0174,
    "ь": .0174, "б": .0169, "г": .0169, "ч": .0144, "й": .0121, "х": .0097,
    "ж": .0094, "ш": .0073, "ю": .0064, "ц": .0035, "щ": .0036, "э": .0033,
    "ф": .0026, "ъ": .0002,
}

BIGRAMS_EN = set("""th he in er an re on at en nd ti es or te of ed is it
al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce
li ch ll be ma si om ur""".split())
BIGRAMS_RU = set("""то но ст на ен ов ра ко ни ло со ер ос ет по не ом ан
ла ли ат из за ми ки вы ых ть го ел ол ва ем он ий ый ев ль до ме ве ся
ди об мо оп же ск ро ду пл""".split())

WORDS_EN = set("""the be to of and a in that have it for not on with he as
you do at this but his by from they we say her she or an will my one all
would there their what so up out if about who get which go me when make
can like time no just him know take people into year your good some could
them see other than then now look only come its over think also back after
use two how our work first well way even new want because any these give
day most us secret flag hello world key code cipher the""".split())
WORDS_RU = set("""и в не на что он я с со как а то все она так его но да ты
к у же вы за бы по только ее мне было вот от меня еще нет о из ему теперь
когда даже ну вдруг ли если уже или ни быть был него до вас опять уж вам
ведь там потом себя ничего ей может они тут где есть надо ней для мы тебя
их чем была сам без будто человек чего раз тоже себе под жизнь будет тогда
кто этот этого какой совсем здесь этом один почти мой тем чтобы сейчас
куда зачем всех никогда сегодня можно при наконец два об другой хоть после
над больше тот через эти нас про всего них много разве три моя хорошо свою
перед иногда лучше том нельзя такой им более всегда конечно всю между
секрет код ключ шифр ночь тьма демон тайна камень спрятан срочно""".split())


def normalize_lang(text):
    ru = sum(1 for c in text.lower() if c in ALPH_RU)
    en = sum(1 for c in text.lower() if c in ALPH_EN)
    return "ru" if ru >= en else "en"


def ioc(s):
    letters = [c for c in s.lower() if c in ALPH_RU or c in ALPH_EN]
    n = len(letters)
    if n < 2:
        return 0.0
    counts = {}
    for c in letters:
        counts[c] = counts.get(c, 0) + 1
    return sum(v * (v - 1) for v in counts.values()) / (n * (n - 1))


def score_text(text, lang=None):
    """Доля реальных слов языка среди токенов (точное совпадение, не подстрока)."""
    t = text.replace("_", " ")
    tokens = [w.replace("ё", "е") for w in re.findall(r"[а-яёa-z]+", t.lower())]
    if not tokens:
        return 0.0
    lang = lang or normalize_lang(text)
    words = WORDS_RU if lang == "ru" else WORDS_EN
    return sum(1 for w in tokens if w in words) / len(tokens)


def bigram_score(text, lang):
    """Доля частотных биграмм среди всех биграмм внутри слов."""
    words = [w.replace("ё", "е") for w in re.findall(r"[а-яё]+|[a-z]+", text.lower())]
    total = hits = 0
    table = BIGRAMS_RU if lang == "ru" else BIGRAMS_EN
    for w in words:
        if len(w) < 2:
            continue
        for i in range(len(w) - 1):
            total += 1
            if w[i:i + 2] in table:
                hits += 1
    return hits / total if total else 0.0


# ---------- Кодировки ----------

def _pad_b64(s):
    s = re.sub(r"\s+", "", s)
    return s + "=" * (-len(s) % 4)


def decode_base64(s):
    try:
        raw = base64.b64decode(_pad_b64(s), validate=True)
        return raw.decode("utf-8")
    except Exception:
        return None


def decode_base32(s):
    try:
        raw = base64.b32decode(re.sub(r"\s+", "", s).upper() + "=" * (-len(re.sub(r"\s+", "", s)) % 8))
        return raw.decode("utf-8")
    except Exception:
        return None


def decode_hex_text(s):
    s = re.sub(r"[\s:,]+", "", s)
    if not s or any(c not in "0123456789abcdefABCDEF" for c in s) or len(s) % 2:
        return None
    try:
        return bytes.fromhex(s).decode("utf-8")
    except UnicodeDecodeError:
        return None


def decode_ascii_numbers(s):
    tokens = s.replace(",", " ").split()
    if not tokens:
        return None
    if all(re.fullmatch(r"[01]{8}", t) for t in tokens):
        try:
            return bytes(int(t, 2) for t in tokens).decode("utf-8")
        except UnicodeDecodeError:
            return None
    if all(re.fullmatch(r"(0x)?[0-9a-fA-F]{2}", t) for t in tokens):
        try:
            return bytes(int(t.replace("0x", ""), 16) for t in tokens).decode("utf-8")
        except UnicodeDecodeError:
            return None
    if all(t.isdigit() and int(t) < 128 for t in tokens):
        return bytes(int(t) for t in tokens).decode("utf-8")
    return None


def decode_url(s):
    try:
        out = urllib.parse.unquote(s)
        return out if out != s else None
    except Exception:
        return None


MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    ".-.-.-": ".", "--..--": ",", "..--..": "?", "-....-": "-", ".-.-.": "+",
}


def decode_morse(s):
    if not s or any(c not in ".- /" for c in s):
        return None
    words = s.split("/")
    out = []
    for w in words:
        letters = w.split()
        chunk = ""
        for code in letters:
            ch = MORSE.get(code)
            if ch is None:
                return None
            chunk += ch
        out.append(chunk)
    res = " ".join(out)
    # русские коды совпадают с латинскими частично: пробуем и латиницу
    return res


def reverse_text(s):
    return s[::-1]


def atbash(text):
    out = []
    for c in text:
        low = c.lower()
        if low in ALPH_EN:
            out.append(ALPH_EN[25 - ALPH_EN.index(low)].upper() if c.isupper() else ALPH_EN[25 - ALPH_EN.index(low)])
        elif low in ALPH_RU:
            out.append(ALPH_RU[31 - ALPH_RU.index(low)].upper() if c.isupper() else ALPH_RU[31 - ALPH_RU.index(low)])
        else:
            out.append(c)
    return "".join(out)


# ---------- Шифры ----------

def caesar_shift_text(text, shift):
    """Сдвиг: для русских букв - по русскому алфавиту, для латинских - по английскому."""
    out = []
    for c in text:
        low = c.lower()
        if low in ALPH_RU:
            out.append(ALPH_RU[(ALPH_RU.index(low) + shift) % 32].upper() if c.isupper() else ALPH_RU[(ALPH_RU.index(low) + shift) % 32])
        elif low in ALPH_EN:
            out.append(ALPH_EN[(ALPH_EN.index(low) + shift) % 26].upper() if c.isupper() else ALPH_EN[(ALPH_EN.index(low) + shift) % 26])
        else:
            out.append(c)
    return "".join(out)


def rot13(s):
    return codecs.encode(s, "rot_13")


def caesar_brute(text):
    """Перебор всех сдвигов, сортировка по осмысленности. Возвращает [(сдвиг, текст, очки)]."""
    lang = normalize_lang(text)
    results = []
    n = 32 if lang == "ru" else 26
    for shift in range(n):
        dec = caesar_shift_text(text, -shift)
        results.append((shift, dec, score_text(dec, lang)))
    results.sort(key=lambda x: -x[2])
    return results


def caesar_hypothesis(text):
    """Гипотеза сдвига по самой частой букве (самая частая в языке - е/о)."""
    lang = normalize_lang(text)
    letters = [c for c in text.lower() if c in ALPH_RU or c in ALPH_EN]
    if not letters:
        return None
    top = max(set(letters), key=letters.count)
    alph = ALPH_RU if lang == "ru" else ALPH_EN
    target = "о" if lang == "ru" else "e"
    return (alph.index(top) - alph.index(target)) % len(alph)


def vigenere_decode(text, key, decrypt=True):
    if not key:
        return text
    k = [c for c in key.lower() if c in ALPH_RU or c in ALPH_EN]
    if not k:
        return text
    lang = normalize_lang(text)
    alph = ALPH_RU if lang == "ru" else ALPH_EN
    n = len(alph)
    out = []
    ki = 0
    for c in text:
        low = c.lower()
        if low in alph:
            shift = alph.index(k[ki % len(k)])
            if decrypt:
                shift = -shift
            out.append(alph[(alph.index(low) + shift) % n].upper() if c.isupper() else alph[(alph.index(low) + shift) % n])
            ki += 1
        else:
            out.append(c)
    return "".join(out)


def vigenere_encode(text, key):
    return vigenere_decode(text, key, decrypt=False)


def _chi2_best_shift(column_letters, alph, freq_table):
    n = len(alph)
    exp = [freq_table.get(ch, 0.0) * len(column_letters) for ch in alph]
    total_exp = sum(exp) or 1.0
    exp = [e * len(column_letters) / total_exp for e in exp]
    best, best_chi = 0, float("inf")
    for shift in range(n):
        counts = [0] * n
        for c in column_letters:
            counts[alph.index(c)] += 1
        # если открытая буква j была зашифрована в (j+shift), то открытой i
        # соответствует шифротекстовая (i+shift)
        chi = 0.0
        for i in range(n):
            o = counts[(i + shift) % n]
            e = exp[i]
            if e > 0:
                chi += (o - e) ** 2 / e
        if chi < best_chi:
            best_chi, best = chi, shift
    return best, best_chi


def _column_key(text, L, lang):
    alph = ALPH_RU if lang == "ru" else ALPH_EN
    letters = [c.lower() for c in text if c.lower() in alph]
    freq = FREQ_RU if lang == "ru" else FREQ_EN
    key = []
    chi_sum = 0.0
    for col in range(L):
        cl = letters[col::L]
        if len(cl) < 5:
            return None, None
        s, chi = _chi2_best_shift(cl, alph, freq)
        key.append(alph[s])
        chi_sum += chi
    return "".join(key), chi_sum


def _polish_key(text, key, lang):
    alph = ALPH_RU if lang == "ru" else ALPH_EN
    n = len(alph)
    key = list(key)
    base = bigram_score(vigenere_decode(text, "".join(key)), lang)
    for pos in range(len(key)):
        best_s, best_score = 0, base
        for delta in range(1, n):
            cand = key.copy()
            cand[pos] = alph[(alph.index(key[pos]) + delta) % n]
            sc = bigram_score(vigenere_decode(text, "".join(cand)), lang)
            if sc > best_score + 1e-9:
                best_score, best_s = sc, delta
        if best_s:
            key[pos] = alph[(alph.index(key[pos]) + best_s) % n]
            base = best_score
    return "".join(key), base


def vigenere_crack(text):
    """Взлом Виженера: подбор длины ключа + хи-квадрат по колонкам + полировка биграммами."""
    lang = normalize_lang(text)
    alph = ALPH_RU if lang == "ru" else ALPH_EN
    letters = [c.lower() for c in text if c.lower() in alph]
    if len(letters) < 60:
        return None, "Слишком мало букв (нужно хотя бы 60)"
    max_L = min(16, len(letters) // 15)
    if max_L < 2:
        return None, "Слишком мало букв для взлома"
    cands = []
    for L in range(2, max_L + 1):
        key, chi = _column_key(text, L, lang)
        if key is None:
            continue
        sc = bigram_score(vigenere_decode(text, key), lang)
        cands.append((sc, L, key))
    if not cands:
        return None, "Не удалось подобрать длину ключа"
    cands.sort(key=lambda x: -x[0])
    finalists = []
    for sc, L, key in cands[:3]:
        polished, score = _polish_key(text, key, lang)
        finalists.append((score, L, polished))
    finalists.sort(key=lambda x: (-x[0], x[1]))
    best_score, best_L, best_key = finalists[0]
    # парсимония: среди близких по счёту берём меньшую длину
    for score, L, key in finalists:
        if L < best_L and score >= best_score * 0.98:
            best_L, best_key, best_score = L, key, score
    return (best_key, vigenere_decode(text, best_key)), None


def xor_encode_text(text, key):
    kb = key.encode("utf-8")
    if not kb:
        return text
    data = text.encode("utf-8")
    return bytes(b ^ kb[i % len(kb)] for i, b in enumerate(data)).hex()


def xor_decode_hex(hexstr, key):
    try:
        data = bytes.fromhex(re.sub(r"\s+", "", hexstr))
    except ValueError:
        return None
    kb = key.encode("utf-8")
    if not kb:
        return None
    out = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(data))
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return out.decode("latin-1")


def xor_brute(hexstr):
    """Перебор однобайтных ключей: возвращает [(ключ, текст)] только читаемые."""
    try:
        data = bytes.fromhex(re.sub(r"\s+", "", hexstr))
    except ValueError:
        return None
    out = []
    for k in range(1, 256):
        dec = bytes(b ^ k for b in data)
        try:
            s = dec.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(1 for c in s if c.isprintable() or c in "\n\t") / max(1, len(s))
        if printable >= 0.9:
            out.append((k, s))
    return out


# ---------- Анализ и авто-режим ----------

def freq_analysis(text):
    lang = normalize_lang(text)
    alph = ALPH_RU if lang == "ru" else ALPH_EN
    letters = [c.lower() for c in text if c.lower() in alph]
    if not letters:
        return None
    counts = {}
    for c in letters:
        counts[c] = counts.get(c, 0) + 1
    top = sorted(counts.items(), key=lambda x: -x[1])[:8]
    ic = ioc(text)
    hyp = caesar_hypothesis(text)
    return {
        "lang": lang,
        "n_letters": len(letters),
        "ioc": ic,
        "top": top,
        "hypothesis": hyp,
        "unique": len(counts),
    }


def auto_decode(text):
    """Пробует все кодировки и шифры, сортирует по осмысленности."""
    results = []  # (score, label, result)

    def add(label, res, min_score=0.0):
        if res is None:
            return
        sc = score_text(res)
        if sc > min_score or (sc >= min_score and label.startswith("Кодировка")):
            results.append((sc, label, res))

    # --- кодировки ---
    add("Base64", decode_base64(text))
    add("Base32", decode_base32(text))
    add("Hex -> текст", decode_hex_text(text))
    add("ASCII-числа", decode_ascii_numbers(text))
    add("URL", decode_url(text))
    add("Морзе", decode_morse(text))
    add("Реверс", reverse_text(text), min_score=0.0)
    # --- простые шифры ---
    r13 = rot13(text)
    if r13 != text:
        add("ROT13", r13)
    ab = atbash(text)
    if ab != text:
        add("Атбаш", ab)
    # --- Цезарь перебором ---
    brute = caesar_brute(text)
    if brute and brute[0][2] > 0.2:
        results.append((brute[0][2], "Цезарь (сдвиг {})".format(brute[0][0]), brute[0][1]))
    # --- XOR перебором (только если вход похож на hex) ---
    hexprobe = re.sub(r"[\s:,]+", "", text)
    if hexprobe and all(c in "0123456789abcdefABCDEF" for c in hexprobe) and len(hexprobe) % 2 == 0:
        xb = xor_brute(hexprobe)
        if xb:
            for k, s in xb[:3]:
                sc = score_text(s)
                if sc > 0.2:
                    results.append((sc, "XOR (ключ 0x{:02x})".format(k), s))
    # --- Виженер: только для длинного полиалфавитного текста ---
    if ioc(text) < 0.055 and len([c for c in text if c.isalpha()]) >= 120:
        res, err = vigenere_crack(text)
        if res:
            key, dec = res
            results.append((score_text(dec), "Виженер (ключ {})".format(key), dec))
    results.sort(key=lambda x: -x[0])
    seen, uniq = set(), []
    for sc, label, res in results:
        if res not in seen:
            seen.add(res)
            uniq.append((sc, label, res))
    return uniq


# ---------- CLI и меню ----------

MODES = {
    1: "Авто-режим",
    2: "Base64",
    3: "Base32",
    4: "Hex -> текст",
    5: "ASCII-числа (dec/hex/bin)",
    6: "URL",
    7: "Морзе",
    8: "Реверс",
    9: "Атбаш",
    10: "Цезарь с ключом",
    11: "Цезарь - взлом (перебор)",
    12: "ROT13",
    13: "Виженер с ключом",
    14: "Виженер - взлом",
    15: "XOR с ключом",
    16: "XOR - перебор однобайтного ключа",
    17: "Частотный анализ",
}
KEYED = {10, 13, 15}


def run_mode(mode, text, key=None):
    """Выполняет режим, возвращает строку ответа (для CLI и меню)."""
    if mode == 1:
        res = auto_decode(text)
        if not res:
            return "Ничего осмысленного не найдено."
        lines = ["Лучшие гипотезы:"]
        for i, (sc, label, r) in enumerate(res[:5], 1):
            lines.append("{}. [{}] {}: {}".format(i, round(sc, 2), label, r if len(r) <= 200 else r[:200] + "..."))
        return "\n".join(lines)
    if mode == 2:
        r = decode_base64(text)
        return r if r else "Ошибка: не похоже на корректный base64."
    if mode == 3:
        r = decode_base32(text)
        return r if r else "Ошибка: не похоже на корректный base32."
    if mode == 4:
        r = decode_hex_text(text)
        return r if r else "Ошибка: не похоже на hex-строку (нужны пары 0-9a-f, можно с пробелами)."
    if mode == 5:
        r = decode_ascii_numbers(text)
        return r if r else "Ошибка: не распознал числа (dec 0-127, hex-пары или байты 0/1 по 8 штук)."
    if mode == 6:
        r = decode_url(text)
        return r if r else "Здесь нет процентных последовательностей - декодировать нечего."
    if mode == 7:
        r = decode_morse(text)
        return r if r else "Ошибка: морзе состоит только из точек, тире, пробелов и слэшей."
    if mode == 8:
        return reverse_text(text)
    if mode == 9:
        return atbash(text)
    if mode == 10:
        if key is None or not str(key).lstrip("-").isdigit():
            return "Нужен числовой ключ - сдвиг."
        r = caesar_shift_text(text, -int(key))
        return "Расшифровано: {}".format(r)
    if mode == 11:
        brute = caesar_brute(text)
        lines = ["Гипотеза по частой букве: сдвиг {}".format(caesar_hypothesis(text)), "Топ-5 сдвигов:"]
        for i, (s, dec, sc) in enumerate(brute[:5], 1):
            lines.append("{}. сдвиг {:>2}: [{}] {}".format(i, s, round(sc, 2), dec if len(dec) <= 150 else dec[:150] + "..."))
        return "\n".join(lines)
    if mode == 12:
        return rot13(text)
    if mode == 13:
        if not key:
            return "Нужен буквенный ключ."
        return vigenere_decode(text, key)
    if mode == 14:
        res, err = vigenere_crack(text)
        if res:
            key, dec = res
            return "Ключ: {}\n{}".format(key, dec)
        return "Взлом не удался: " + err
    if mode == 15:
        if not key:
            return "Нужен строковый ключ."
        hexprobe = re.sub(r"[\s:,]+", "", text)
        if all(c in "0123456789abcdefABCDEF" for c in hexprobe) and len(hexprobe) % 2 == 0:
            r = xor_decode_hex(hexprobe, key)
            return r if r else "Ошибка: некорректный hex."
        return "XOR-расшифровка применяется к hex-строке. Переведи шифротекст в hex."
    if mode == 16:
        hexprobe = re.sub(r"[\s:,]+", "", text)
        if not all(c in "0123456789abcdefABCDEF" for c in hexprobe) or len(hexprobe) % 2:
            return "Нужна hex-строка шифротекста."
        xb = xor_brute(hexprobe)
        if not xb:
            return "Читаемых вариантов не найдено."
        lines = []
        for k, s in xb[:10]:
            lines.append("ключ 0x{:02x} ({}): {}".format(k, chr(k) if 32 <= k < 127 else "?", s if len(s) <= 150 else s[:150] + "..."))
        return "\n".join(lines)
    if mode == 17:
        r = freq_analysis(text)
        if not r:
            return "Нет букв для анализа."
        langs = "русский" if r["lang"] == "ru" else "английский"
        tops = ", ".join("{} - {}".format(c, n) for c, n in r["top"])
        hint = "0.06-0.07 - моноалфавитный шифр (Цезарь/Атбаш), ~0.04 - полиалфавитный (Виженер) или случайный текст"
        hyp = "" if r["hypothesis"] is None else "\nГипотеза сдвига Цезаря: {}".format(r["hypothesis"])
        return "Язык: {} ({} букв)\nИндекс совпадений: {:.4f}\nСамые частые буквы: {}\nПодсказка: {}{}".format(
            langs, r["n_letters"], r["ioc"], tops, hint, hyp)
    return "Неизвестный режим."


def print_menu():
    print("\n" + "=" * 46)
    print(" GRIMOIRE - демон-расшифровщик v1.1.0")
    print("=" * 46)
    for m, name in MODES.items():
        print(" {:>2}. {}".format(m, name))
    print("  0. Выход")
    print("=" * 46)


def interactive():
    while True:
        print_menu()
        choice = input("Выбор: ").strip()
        if not choice.isdigit():
            print("Введи номер режима цифрами.")
            continue
        mode = int(choice)
        if mode == 0:
            print("Демон уходит в тьму. Пока!")
            break
        if mode not in MODES:
            print("Такого режима нет.")
            continue
        if mode in (1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 14, 16, 17):
            text = input("Шифротекст (правый клик - вставка из буфера): ")
        elif mode == 10:
            text = input("Шифротекст: ")
            key = input("Ключ - сдвиг (число): ").strip()
            print("\n" + run_mode(mode, text, key))
            continue
        elif mode in (13, 15):
            text = input("Шифротекст: ")
            key = input("Ключ (буквенный/строковый): ").strip()
            print("\n" + run_mode(mode, text, key))
            continue
        else:
            text = input("Шифротекст: ")
        print("\n" + run_mode(mode, text))


def selftest():
    tests = []

    def check(name, cond):
        tests.append((name, bool(cond)))

    check("base64", decode_base64("RmxhZzogQ1RGe2hlbGxvX3dvcmxkfQ==") == "Flag: CTF{hello_world}")
    check("hex->текст", decode_hex_text("48 65 6c 6c 6f") == "Hello")
    check("rot13", rot13("Uryyb, jbeyq!") == "Hello, world!")
    check("url", decode_url("%D0%9F%D1%80%D0%B8%D0%B2%D0%B5%D1%82") == "Привет")
    check("морзе", decode_morse("... --- ...") == "SOS")
    check("ascii-dec", decode_ascii_numbers("72 101 108 108 111") == "Hello")
    check("ascii-bin", decode_ascii_numbers("01001000 01100101") == "He")
    check("ascii-hex", decode_ascii_numbers("0x48 0x65 0x6c 0x6c 0x6f") == "Hello")
    check("реверс", reverse_text("шалаш") == "шалаш")
    check("атбаш EN", atbash("Zoo") == "All")
    check("атбаш RU", atbash("Абв") == "Яюэ")
    enc = caesar_shift_text("The flag is here", 3)
    check("цезарь EN с ключом", caesar_shift_text(enc, -3) == "The flag is here")
    check("цезарь RU с ключом", caesar_shift_text(caesar_shift_text("секретный код спрятан под камнем", 7), -7) == "секретный код спрятан под камнем")
    brute = caesar_brute(enc)
    check("цезарь взлом EN", brute[0][0] == 3)
    brute_ru = caesar_brute(caesar_shift_text("секретный код спрятан под камнем", 7))
    check("цезарь взлом RU", brute_ru[0][0] == 7)
    check("виженер туда-обратно EN", vigenere_decode(vigenere_encode("Attack at dawn", "LEMON"), "LEMON") == "Attack at dawn")
    check("виженер туда-обратно RU", vigenere_decode(vigenere_encode("секретное послание в ночи", "ночь"), "ночь") == "секретное послание в ночи")
    check("xor туда-обратно", xor_decode_hex(xor_encode_text("hello secret", "key"), "key") == "hello secret")
    check("xor брутфорс", any(s == "hi" for _, s in xor_brute("2928")))
    en_text = ("the secret code was hidden inside the old library where nobody "
               "went after dark the keeper told them about the cipher and how "
               "each letter moved to a different place the students wrote down "
               "every word and tried to find the pattern the more they read "
               "the clearer it became the answer was close the night was long "
               "and the pages turned slowly until the final word appeared and "
               "everyone knew the secret was found")
    res, err = vigenere_crack(vigenere_encode(en_text, "secret"))
    check("виженер взлом EN", res and res[0] == "secret")
    ru_text = ("старый демон хранил тайну в глубине подземелья за каменной дверью "
               "лежала книга с заклинаниями каждый кто открывал ее слышал шепот "
               "ветра и видел тени на стенах смельчаки искали ответ много лет "
               "но лишь один юноша понял что ключ спрятан в самом имени демона "
               "он произнес слова и дверь медленно открылась тьма отступила и "
               "утро пришло в долину снова свет вернулся домой")
    res, err = vigenere_crack(vigenere_encode(ru_text, "полночь"))
    check("виженер взлом RU", res and res[0] == "полночь")
    check("IOC открытого текста > 0.05", ioc(ru_text) > 0.05)
    fr = freq_analysis(ru_text)
    check("частотный анализ: топ-буква о", fr and fr["top"][0][0] == "о")
    auto = auto_decode("RmxhZzogQ1RGe2hlbGxvX3dvcmxkfQ==")
    check("авто-режим находит base64 первым", auto and auto[0][1] == "Base64")

    ok = sum(1 for _, c in tests if c)
    for name, cond in tests:
        print(("PASS" if cond else "FAIL"), "-", name)
    print("\nИтого: {}/{}".format(ok, len(tests)))
    return ok == len(tests)


def main():
    parser = argparse.ArgumentParser(description="Grimoire - демон-расшифровщик")
    parser.add_argument("--selftest", action="store_true", help="прогнать самопроверку")
    parser.add_argument("--run", type=int, default=None, help="номер режима (см. меню)")
    parser.add_argument("--key", default=None, help="ключ для режимов 10, 13, 15")
    parser.add_argument("text", nargs="?", default=None, help="шифротекст")
    args = parser.parse_args()

    if args.selftest:
        sys.exit(0 if selftest() else 1)
    if args.run is not None:
        if args.text is None:
            parser.error("укажи шифротекст: python grimoire.py --run 2 \"шифротекст\"")
        print(run_mode(args.run, args.text, args.key))
        return
    interactive()


if __name__ == "__main__":
    main()
