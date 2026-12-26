#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Grimoire v1.1.1 — демон-расшифровщик классических шифров на чистом Python.

Возможности:
  - авто-режим: сам перебирает кодировки и шифры, сортирует по осмысленности
  - кодировки: base64, base32, hex, ASCII-числа (dec/bin/hex), URL, морзе, реверс, Атбаш
  - шифры: Цезарь (EN/RU), ROT13, Виженер (EN/RU), XOR (байтовый, стандартный)
  - криптоанализ: взлом Цезаря перебором, взлом Виженера (IoC + частоты + биграммы),
    перебор однобайтного XOR, частотный анализ
  - CLI: --run <номер> "шифротекст" [--key ключ], --selftest

Только для образовательных целей и законных задач (CTF, собственные данные).
"""

import sys
import re
import math
import base64
import codecs
import urllib.parse
import argparse
from collections import Counter

VERSION = "1.1.1"

# ---------------------------------------------------------------- алфавиты

EN = "abcdefghijklmnopqrstuvwxyz"
RU = "абвгдежзийклмнопрстуфхцчшщъыьэюя"  # 32 буквы, "ё" нормализуется в "е"

EN_FREQ = {
    'a': 8.17, 'b': 1.49, 'c': 2.78, 'd': 4.25, 'e': 12.70, 'f': 2.23,
    'g': 2.02, 'h': 6.09, 'i': 6.97, 'j': 0.15, 'k': 0.77, 'l': 4.03,
    'm': 2.41, 'n': 6.75, 'o': 7.51, 'p': 1.93, 'q': 0.10, 'r': 5.99,
    's': 6.33, 't': 9.06, 'u': 2.76, 'v': 0.98, 'w': 2.36, 'x': 0.15,
    'y': 1.97, 'z': 0.07,
}

RU_FREQ = {
    'о': 10.98, 'е': 8.45, 'а': 7.98, 'и': 7.36, 'н': 6.70, 'т': 6.17,
    'с': 5.48, 'р': 4.79, 'в': 4.53, 'л': 4.35, 'к': 3.49, 'м': 3.21,
    'д': 2.93, 'п': 2.65, 'у': 2.46, 'я': 2.05, 'ы': 1.85, 'з': 1.78,
    'ь': 1.71, 'г': 1.66, 'б': 1.52, 'ч': 1.43, 'й': 1.09, 'х': 0.96,
    'ж': 0.88, 'ю': 0.64, 'ш': 0.58, 'ц': 0.49, 'щ': 0.37, 'э': 0.30,
    'ф': 0.26, 'ъ': 0.02,
}

# частые биграммы, частоты в % (приближённые) — для полировки ключа Виженера
BGRAM_EN = {
    'th': 3.56, 'he': 3.07, 'in': 2.43, 'er': 2.05, 'an': 1.99, 're': 1.85,
    'on': 1.76, 'at': 1.49, 'en': 1.45, 'nd': 1.35, 'ti': 1.34, 'es': 1.29,
    'or': 1.28, 'te': 1.20, 'of': 1.17, 'ed': 1.17, 'is': 1.13, 'it': 1.12,
    'al': 1.08, 'ar': 1.07, 'st': 1.05, 'to': 1.04, 'nt': 1.04, 'ng': 0.95,
    'se': 0.93, 'ha': 0.93, 'as': 0.87, 'ou': 0.86, 'io': 0.83, 'le': 0.83,
    've': 0.81, 'co': 0.79, 'me': 0.79, 'de': 0.76, 'hi': 0.75, 'ri': 0.73,
    'ro': 0.73, 'ic': 0.71, 'ne': 0.69, 'ea': 0.69, 'ra': 0.69, 'ce': 0.65,
}

BGRAM_RU = {
    'ст': 2.40, 'ен': 2.20, 'но': 1.90, 'то': 1.90, 'на': 1.80, 'ов': 1.60,
    'ни': 1.60, 'ра': 1.60, 'ко': 1.50, 'ер': 1.50, 'ос': 1.40, 'ти': 1.30,
    'ол': 1.30, 'ре': 1.30, 'вы': 1.20, 'ло': 1.20, 'по': 1.20, 'ес': 1.10,
    'во': 1.10, 'ка': 1.10, 'не': 1.10, 'да': 1.00, 'он': 1.00, 'ми': 0.95,
    'ли': 0.95, 'ан': 0.94, 'го': 0.92, 'от': 0.90, 'со': 0.88, 'ия': 0.85,
    'ть': 0.82, 'ел': 0.80, 'ри': 0.80, 'та': 0.78, 'от': 0.78, 'мн': 0.75,
    ' че': 0.0, 'чи': 0.72, 'ше': 0.70, 'ел': 0.80,
}

WORDS_EN = (
    "the be to of and a in that have i it for not on with he as you do at "
    "this but his by from they we say her she or an will my one all would "
    "there their what so up out if about who get which go me when make can "
    "like time no just him know take people into year your good some could "
    "them see other than then now look only come its over think also back "
    "after use two how our work first well way even new want because any "
    "these give day most us flag ctf secret hello world midnight quick brown "
    "fox jumps over lazy dog computer network python game code word text key "
    "read write light house water night moon shadow under above"
).split()

WORDS_RU = (
    "и в не на я быть он с как а то все она так его но да ты к у же вы за бы "
    "по только ее мне было вот от меня еще нет о из ему теперь когда даже ну "
    "вдруг ли если уже или ни был него до вас нибудь опять уж вам ведь там "
    "потом себя ничего ей может они тут где есть надо ней для мы тебя их чем "
    "была сам чтоб без будто человек чего раз тоже себе под жизнь будет ж "
    "тогда кто этот говорил того потому этого какой совсем ним здесь этом "
    "один почти мой тем чтобы нее кажется сейчас были куда зачем всех никогда "
    "можно при наконец два другой хоть после над больше тот через эти нас про "
    "всего них какая много разве три эту моя впрочем хорошо свою этой перед "
    "иногда лучше чуть том нельзя такой им более всегда конечно всю между "
    "субмариной ключ шифр демон тьма свет огонь вода камень земля день "
    "время год дело человек рука слово работа система город"
).split()

WORDS_ALL = set(WORDS_EN) | set(WORDS_RU)

MORSE = {
    '.-': 'a', '-...': 'b', '-.-.': 'c', '-..': 'd', '.': 'e', '..-.': 'f',
    '--.': 'g', '....': 'h', '..': 'i', '.---': 'j', '-.-': 'k', '.-..': 'l',
    '--': 'm', '-.': 'n', '---': 'o', '.--.': 'p', '--.-': 'q', '.-.': 'r',
    '...': 's', '-': 't', '..-': 'u', '...-': 'v', '.--': 'w', '-..-': 'x',
    '-.--': 'y', '--..': 'z',
    '-----': '0', '.----': '1', '..---': '2', '...--': '3', '....-': '4',
    '.....': '5', '-....': '6', '--...': '7', '---..': '8', '----.': '9',
}


def norm_yo(text):
    """Приводит ё/Ё к е/Е — единый алфавит для всех шифров."""
    return text.replace("ё", "е").replace("Ё", "Е")


def looks_like_hex(text):
    t = text.strip()
    if not t:
        return False
    parts = t.split()
    return all(re.fullmatch(r'(0x)?[0-9a-fA-F]+', p) for p in parts)


def hex_to_bytes(text):
    parts = text.strip().replace("0x", "0x").split()
    raw = "".join(p[2:] if p.lower().startswith("0x") else p for p in parts)
    if not raw or len(raw) % 2 != 0:
        return None
    try:
        return bytes.fromhex(raw)
    except ValueError:
        return None


def bytes_to_text(data):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="replace")


# ---------------------------------------------------------------- декодеры

def decode_base64(text):
    t = "".join(text.split())
    if len(t) % 4 != 0 or not re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', t):
        return None
    try:
        out = base64.b64decode(t, validate=True)
        res = bytes_to_text(out)
        if any(ord(c) < 9 for c in res):
            return None
        return res
    except Exception:
        return None


def decode_base32(text):
    t = "".join(text.split()).upper()
    if not re.fullmatch(r'[A-Z2-7]+={0,6}', t):
        return None
    try:
        out = base64.b32decode(t)
        res = bytes_to_text(out)
        if any(ord(c) < 9 for c in res):
            return None
        return res
    except Exception:
        return None


def decode_hex(text):
    data = hex_to_bytes(text)
    if data is None:
        return None
    res = bytes_to_text(data)
    if any(ord(c) < 9 for c in res):
        return None
    return res


def decode_ascii_numbers(text):
    tokens = text.split()
    if not tokens:
        return None
    try:
        if all(re.fullmatch(r'0x[0-9a-fA-F]+', p) for p in tokens):
            nums = [int(p, 16) for p in tokens]
        elif all(re.fullmatch(r'[01]{1,8}', p) for p in tokens):
            nums = [int(p, 2) for p in tokens]
        elif all(p.isdigit() for p in tokens):
            nums = [int(p) for p in tokens]
        else:
            return None
    except ValueError:
        return None
    if not nums or any(n < 9 or n > 0x10FFFF for n in nums):
        return None
    return "".join(chr(n) for n in nums)


def decode_url(text):
    if "%" not in text:
        return None
    return urllib.parse.unquote(text)


def decode_morse(text):
    if not text or set(text) - {'.', '-', '/', ' '}:
        return None
    words = text.split("/")
    out_words = []
    for w in words:
        letters = w.split()
        if not letters:
            continue
        out = []
        for l in letters:
            ch = MORSE.get(l)
            if ch is None:
                return None
            out.append(ch)
        out_words.append("".join(out))
    if not out_words:
        return None
    return " ".join(out_words)


def decode_reverse(text):
    return text[::-1]


def atbash(text):
    text = norm_yo(text)
    out = []
    for ch in text:
        low = ch.lower()
        if low in EN:
            new = EN[25 - EN.index(low)]
        elif low in RU:
            new = RU[31 - RU.index(low)]
        else:
            new = ch
        out.append(new.upper() if ch.isupper() else new)
    return "".join(out)


# ---------------------------------------------------------------- шифры

def caesar_shift(text, shift):
    """Сдвигает буквы на shift. Отрицательный shift = шифрование."""
    text = norm_yo(text)  # v1.1.1: фикс ё-нормализации
    out = []
    for ch in text:
        low = ch.lower()
        if low in EN:
            new = EN[(EN.index(low) + shift) % 26]
        elif low in RU:
            new = RU[(RU.index(low) + shift) % 32]
        else:
            out.append(ch)
            continue
        out.append(new.upper() if ch.isupper() else new)
    return "".join(out)


def rot13(text):
    return codecs.encode(text, "rot13")


def _alpha_of(ch):
    if ch in EN:
        return EN, 26
    if ch in RU:
        return RU, 32
    return None, 0


def vigenere_decode(text, key):
    text = norm_yo(text)
    key = norm_yo(key)
    if not key:
        return None
    key_letters = [c for c in key.lower() if c in EN or c in RU]
    if not key_letters:
        return None
    out = []
    ki = 0
    for ch in text:
        low = ch.lower()
        alpha, size = _alpha_of(low)
        if alpha is None:
            out.append(ch)
            continue
        kl = key_letters[ki % len(key_letters)]
        kalpha, _ = _alpha_of(kl)
        shift = kalpha.index(kl)
        new = alpha[(alpha.index(low) - shift) % size]
        out.append(new.upper() if ch.isupper() else new)
        ki += 1
    return "".join(out)


def vigenere_encode(text, key):
    """Шифрование = декодирование с «обратным» ключом."""
    key = norm_yo(key)
    inv = []
    for ch in key.lower():
        alpha, size = _alpha_of(ch)
        if alpha is None:
            continue
        inv.append(alpha[-alpha.index(ch) % size])
    return vigenere_decode(text, "".join(inv)) or ""


def xor_decode(text, key):
    data = hex_to_bytes(text) if looks_like_hex(text) else text.encode("utf-8")
    if data is None:
        return None
    kdata = hex_to_bytes(key) if looks_like_hex(key) else key.encode("utf-8")
    if not kdata:
        return None
    out = bytes(b ^ kdata[i % len(kdata)] for i, b in enumerate(data))
    return bytes_to_text(out)


def xor_brute(text):
    data = hex_to_bytes(text) if looks_like_hex(text) else None
    if data is None:
        return []
    results = []
    for k in range(1, 256):
        out = bytes(b ^ k for b in data)
        try:
            res = out.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(1 for c in res if c.isprintable() or c == "\n") / max(len(res), 1)
        if printable < 0.9:
            continue
        results.append((k, res, printable))
    return results


# ---------------------------------------------------------------- анализ

def letters_only(text):
    t = norm_yo(text).lower()
    return "".join(c for c in t if c in EN or c in RU)


def detect_lang(text):
    en = sum(1 for c in text.lower() if c in EN)
    ru = sum(1 for c in text.lower() if c in RU)
    return "ru" if ru > en else "en"


def ioc(text):
    letters = letters_only(text)
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def score_text(text):
    """Оценка осмысленности: целые токены, совпавшие со словарём."""
    tokens = re.findall(r'[a-zа-яё]+', norm_yo(text).lower())
    if not tokens:
        return 0.0
    hits = sum(len(t) for t in tokens if t in WORDS_ALL)
    return hits / len(tokens)


def bigram_score(text):
    letters = letters_only(text)
    table = BGRAM_RU if detect_lang(letters) == "ru" else BGRAM_EN
    if len(letters) < 2:
        return 0.0
    s = 0.0
    for i in range(len(letters) - 1):
        s += math.log(max(table.get(letters[i:i + 2], 0.001), 0.001))
    return s / (len(letters) - 1)


def _chi2_best_shift(column, lang):
    freq = RU_FREQ if lang == "ru" else EN_FREQ
    alpha = RU if lang == "ru" else EN
    size = len(alpha)
    obs = Counter(column)
    n = len(column)
    best, best_shift = None, 0
    for s in range(size):
        chi = 0.0
        for i, ch in enumerate(alpha):
            expected = freq[alpha[(i - s) % size]] / 100.0 * n
            chi += (obs.get(ch, 0) - expected) ** 2 / max(expected, 0.5)
        if best is None or chi < best:
            best, best_shift = chi, s
    return best_shift, best


def _vigenere_key_for_len(letters, L, lang):
    key = []
    for j in range(L):
        col = letters[j::L]
        shift, _ = _chi2_best_shift(col, lang)
        key.append(shift)
    return key


def _decode_with_shifts(text, key, lang):
    alpha = RU if lang == "ru" else EN
    size = len(alpha)
    out = []
    ki = 0
    for ch in text:
        low = ch.lower()
        if low not in alpha:
            out.append(ch)
            continue
        new = alpha[(alpha.index(low) - key[ki % len(key)]) % size]
        out.append(new.upper() if ch.isupper() else new)
        ki += 1
    return "".join(out)


def vigenere_crack(text):
    """Взлом Виженера: подбор длины ключа (IoC+биграммы), частоты, полировка."""
    letters = letters_only(text)
    n = len(letters)
    lang = detect_lang(letters)
    if n < 60:
        return None, "мало данных (нужно ≥ 60 букв)"
    candidates = []
    for L in range(2, 13):
        if n // L < 15:
            break
        key = _vigenere_key_for_len(letters, L, lang)
        plain = _decode_with_shifts(text, key, lang)
        candidates.append((L, key, bigram_score(plain)))
    if not candidates:
        return None, "текст слишком короткий для взлома"
    best_score = max(c[2] for c in candidates)
    chosen = next(c for c in candidates if c[2] >= best_score - 0.02)
    L, key, _ = chosen
    # полировка ключа: биграммы + словарные слова, стипест-асцент по колонкам
    size = 32 if lang == "ru" else 26
    def combined(txt):
        return bigram_score(txt) + 2.0 * score_text(txt)
    for _round in range(8):
        changed = False
        for j in range(L):
            base_s = combined(_decode_with_shifts(text, key, lang))
            best_d, best_s = key[j], base_s
            for d in range(size):
                if d == key[j]:
                    continue
                trial = key[:]
                trial[j] = d
                s = combined(_decode_with_shifts(text, trial, lang))
                if s > best_s:
                    best_d, best_s = d, s
            if best_d != key[j]:
                key = key[:]
                key[j] = best_d
                changed = True
        if not changed:
            break
    key_str = "".join((RU if lang == "ru" else EN)[k] for k in key)
    return key_str, _decode_with_shifts(text, key, lang)


def chi2_text(text, lang=None):
    """Хи-квадрат распределения букв текста против эталона языка (меньше = лучше)."""
    letters = letters_only(text)
    if len(letters) < 4:
        return float("inf")
    if lang is None:
        lang = detect_lang(letters)
    alpha = RU if lang == "ru" else EN
    freq = RU_FREQ if lang == "ru" else EN_FREQ
    obs = Counter(letters)
    n = len(letters)
    chi = 0.0
    for ch in alpha:
        expected = freq[ch] / 100.0 * n
        chi += (obs.get(ch, 0) - expected) ** 2 / max(expected, 0.5)
    return chi / n


def caesar_brute(text):
    """Перебор всех сдвигов; возвращает список (сдвиг, текст, оценка)."""
    letters = letters_only(text)
    if not letters:
        return []
    lang = detect_lang(letters)
    size = 32 if lang == "ru" else 26
    results = []
    for s in range(size):
        dec = caesar_shift(text, -s)
        results.append((s, dec, chi2_text(dec, lang)))
    results.sort(key=lambda r: r[2])
    return results


def frequency_analysis(text):
    letters = letters_only(text)
    lang = detect_lang(letters)
    alpha = RU if lang == "ru" else EN
    freq = RU_FREQ if lang == "ru" else EN_FREQ
    size = len(alpha)
    n = len(letters)
    top = Counter(letters).most_common(5)
    ic = ioc(text)
    # гипотеза Цезаря: подбираем сдвиг по хи-квадрат
    best_shift, _ = _chi2_best_shift(letters, lang)
    kind = "моноалфавитный (Цезарь/Атбаш)" if ic > 0.058 else \
           "не односимвольная подстановка (Виженер?)"
    return {
        "lang": lang, "n": n, "ioc": ic, "top": top,
        "caesar_hypothesis": best_shift, "kind": kind,
    }


# ---------------------------------------------------------------- авто-режим

def auto_decode(text):
    candidates = []

    decoders = [
        ("base64", decode_base64), ("base32", decode_base32),
        ("hex", decode_hex), ("ASCII-числа", decode_ascii_numbers),
        ("URL", decode_url), ("морзе", decode_morse),
    ]
    for name, fn in decoders:
        try:
            res = fn(text)
        except Exception:
            res = None
        if res and res.strip() and res != text:
            candidates.append((name, res, score_text(res)))

    for name, fn in [("rot13", rot13), ("Атбаш", atbash), ("реверс", decode_reverse)]:
        res = fn(text)
        if res != text and res.strip():
            candidates.append((name, res, score_text(res)))

    brute = caesar_brute(text)
    if brute:
        s, dec, chi = brute[0]
        sc = score_text(dec)
        if sc > 0:
            candidates.append((f"Цезарь, сдвиг {s}", dec, sc))

    letters = letters_only(text)
    if len(letters) >= 120 and ioc(text) > 0.055:
        key, dec = vigenere_crack(text)
        if dec and dec != text:
            candidates.append((f"Виженер, ключ {key}", dec, score_text(dec)))

    seen, uniq = set(), []
    for c in sorted(candidates, key=lambda x: -x[2]):
        if c[1] not in seen:
            seen.add(c[1])
            uniq.append(c)
    return uniq


# ---------------------------------------------------------------- вывод

def print_candidates(cands, limit=5):
    if not cands:
        print("Ничего не распознал. Попробуй указать шифр вручную.")
        return
    for i, (name, res, sc) in enumerate(cands[:limit], 1):
        preview = res if len(res) <= 200 else res[:200] + "..."
        print(f"{i}. [{name}] (осмысленность {sc:.2f})\n   {preview}")


def print_caesar_crack(text):
    results = caesar_brute(text)
    if not results:
        print("В тексте нет букв для анализа.")
        return
    lang = detect_lang(letters_only(text))
    print(f"Перебор сдвигов ({'русский' if lang == 'ru' else 'английский'} алфавит):\n")
    for s, dec, sc in results[:5]:
        preview = dec if len(dec) <= 120 else dec[:120] + "..."
        print(f"  сдвиг {s:2d}: {preview}   [хи-квадрат {sc:.1f}]")
    best = results[0]
    if best[2] < 2:
        print("\nНи один сдвиг не дал осмысленного текста — возможно, это не Цезарь.")
    else:
        print(f"\nЛучший сдвиг: {best[0]}")


def print_freq(text):
    info = frequency_analysis(text)
    lang = "русский" if info["lang"] == "ru" else "английский"
    print(f"Язык: {lang}, букв: {info['n']}")
    print(f"Индекс совпадений: {info['ioc']:.4f} (~0.06 — Цезарь/Виженер, 0.03-0.04 — другое)")
    print(f"Тип шифра: {info['kind']}")
    print("Топ букв: " + ", ".join(f"{c} ({n})" for c, n in info["top"]))
    print(f"Гипотеза по Цезарю: сдвиг {info['caesar_hypothesis']}")


def print_vigenere_crack(text):
    key, dec = vigenere_crack(text)
    if dec is None:
        print(f"Взлом не удался: {key}")
        return
    print(f"Ключ: {key}")
    print(f"Расшифровано:\n{dec}")
    print("\nЕсли текст почти осмысленный, но есть 1-2 странные буквы —")
    print("возьми ключ и докрути его в пункте 13 (Виженер с ключом).")


def print_xor_brute(text):
    results = xor_brute(text)
    if not results:
        print("Перебор не дал читаемых результатов (или вход не hex).")
        return
    print(f"Найдено {len(results)} читаемых вариантов:\n")
    for k, res, p in results[:8]:
        ch = chr(k) if 32 <= k < 127 else f"0x{k:02x}"
        preview = res if len(res) <= 100 else res[:100] + "..."
        print(f"  ключ {ch!r}: {preview}")
    if results:
        print(f"\nЛучший по читаемости: ключ {results[0][0]}")


# ---------------------------------------------------------------- меню

MENU = """
════════════════════════════════════════════════
  GRIMOIRE {v} — демон-расшифровщик
════════════════════════════════════════════════
  1. Авто-режим             10. Цезарь с ключом
  2. Base64                 11. Цезарь - взлом
  3. Base32                 12. ROT13
  4. Hex                    13. Виженер с ключом
  5. ASCII-числа            14. Виженер - взлом
  6. URL                    15. XOR с ключом
  7. Морзе                  16. XOR - перебор
  8. Реверс                 17. Частотный анализ
  9. Атбаш                   0. Выход
════════════════════════════════════════════════
""".format(v=VERSION)


def run_mode(num, text, key=None):
    if num == 1:
        print_candidates(auto_decode(text))
    elif num == 2:
        r = decode_base64(text)
        print(r if r else "Не похоже на base64.")
    elif num == 3:
        r = decode_base32(text)
        print(r if r else "Не похоже на base32.")
    elif num == 4:
        r = decode_hex(text)
        print(r if r else "Не похоже на hex.")
    elif num == 5:
        r = decode_ascii_numbers(text)
        print(r if r else "Не похоже на ASCII-числа.")
    elif num == 6:
        print(decode_url(text))
    elif num == 7:
        r = decode_morse(text)
        print(r if r else "Не похоже на морзе.")
    elif num == 8:
        print(decode_reverse(text))
    elif num == 9:
        print(atbash(text))
    elif num == 10:
        try:
            shift = int(key)
        except (TypeError, ValueError):
            print("Ключ должен быть числом.")
            return
        print(caesar_shift(text, -shift))
    elif num == 11:
        print_caesar_crack(text)
    elif num == 12:
        print(rot13(text))
    elif num == 13:
        r = vigenere_decode(text, key or "")
        print(r if r else "Ключ должен состоять из букв.")
    elif num == 14:
        print_vigenere_crack(text)
    elif num == 15:
        r = xor_decode(text, key or "")
        print(r if r else "Не удалось выполнить XOR (проверь ключ).")
    elif num == 16:
        print_xor_brute(text)
    elif num == 17:
        print_freq(text)
    else:
        print("Нет такого режима.")


def menu():
    print(MENU)
    while True:
        choice = input("Выбор: ").strip()
        if choice == "0":
            break
        if not choice.isdigit() or not (1 <= int(choice) <= 17):
            print("Введи число от 1 до 17 или 0 для выхода.")
            continue
        num = int(choice)
        key = None
        if num in (10, 13, 15):
            key = input("Ключ: ").strip()
            if not key:
                print("Ключ не введён.")
                continue
        text = input("Шифротекст: ")
        if not text.strip():
            print("Пустой ввод.")
            continue
        run_mode(num, text, key)
        print()


def selftest():
    tests = []

    def t(name, cond):
        tests.append((name, bool(cond)))

    # кодировки
    t("base64", decode_base64("RmxhZzogQ1RGe2hlbGxvX3dvcmxkfQ==") == "Flag: CTF{hello_world}")
    t("base32", decode_base32("NBSWY3DPEB3W64TMMQ======") == "hello world")
    t("hex", decode_hex("48 65 6c 6c 6f") == "Hello")
    t("ascii dec", decode_ascii_numbers("72 101 108 108 111") == "Hello")
    t("ascii bin", decode_ascii_numbers("01001000 01101001") == "Hi")
    t("ascii hex", decode_ascii_numbers("0x48 0x65") == "He")
    t("url", decode_url("hello%20world") == "hello world")
    t("морзе", decode_morse("-- --- .-. ... .") == "morse")
    t("реверс", decode_reverse("шалаш") == "шалаш")
    t("атбаш EN roundtrip", atbash(atbash("cvere")) == "cvere")
    t("атбаш RU roundtrip", atbash(atbash("субмарина")) == "субмарина")

    # Цезарь
    ct_en = caesar_shift("the quick brown fox jumps over the lazy dog", 3)
    t("цезарь EN", caesar_shift(ct_en, -3) == "the quick brown fox jumps over the lazy dog")
    for phrase in ("привет мир", "субмариной", "шифрование текста"):
        ct = caesar_shift(phrase, 7)
        t(f"цезарь RU '{phrase}'", caesar_shift(ct, -7) == phrase)
    t("ё-нормализация", caesar_shift("ёжик", -3) == "вгез" and "ё" not in caesar_shift("ёжик", 0))
    brute_en = caesar_brute(ct_en)
    t("взлом Цезаря EN", brute_en[0][0] == 3 and "quick brown fox" in brute_en[0][1])
    brute_ru = caesar_brute(caesar_shift("шифрование текста", 7))
    t("взлом Цезаря RU", brute_ru[0][0] == 7)

    # ROT13
    t("rot13", rot13("Uryyb, jbeyq!") == "Hello, world!")

    # Виженер
    vt = vigenere_encode("the quick brown fox jumps over the lazy dog again and again", "secret")
    t("виженер EN с ключом", vigenere_decode(vt, "secret") == "the quick brown fox jumps over the lazy dog again and again")
    ru_text = ("в старом замке жил демон который охранял древний шифр и ключ от него "
               "никто не мог найти потому что демон был хитер и быстр как тень ночью "
               "он читал книги по криптографии и считал частоты букв в словах")
    vt_ru = vigenere_encode(ru_text, "ключ")
    t("виженер RU с ключом", vigenere_decode(vt_ru, "ключ") == ru_text)
    vt_en = vigenere_encode(
        "the art of war teaches us to rely not on the likelihood of the enemy not "
        "coming but on our own readiness to receive him not on the chance of his "
        "not attacking but rather on the fact that we have made our position "
        "unassailable if you know the enemy and know yourself you need not fear "
        "the result of a hundred battles if you know yourself but not the enemy "
        "for every victory gained you will also suffer a defeat", "secret")
    key_en, dec_en = vigenere_crack(vt_en)
    t("взлом Виженера EN", key_en == "secret")
    vt_ru = vigenere_encode(
        "демон читал древние книги по ночам и изучал шифры всех народов мира он "
        "знал что каждая буква это тень звука а каждый звук это эхо смысла "
        "ночные записи демона были полны тайных знаков и больших чисел", "темнота")
    key_ru, dec_ru = vigenere_crack(vt_ru)
    t("взлом Виженера RU", key_ru == "темнота")

    # XOR
    data = "Attack at dawn".encode("utf-8")
    ct_hex = bytes(b ^ ord('K') for b in data).hex()
    t("xor с ключом", xor_decode(ct_hex, "K") == "Attack at dawn")
    found = xor_brute(ct_hex)
    t("xor перебор", any(k == ord('K') for k, _, _ in found))
    key2 = xor_decode(bytes(a ^ b for a, b in zip(
        "Attack at dawn".encode(), b"keykeykeykeyke")).hex(), "key")
    t("xor строковый ключ", key2 == "Attack at dawn")

    # частотный анализ и авто
    info = frequency_analysis("the quick brown fox jumps over the lazy dog " * 3)
    t("частотный анализ EN", 0.04 < info["ioc"] < 0.09 and info["lang"] == "en")
    auto = auto_decode("RmxhZzogQ1RGe2hlbGxvX3dvcmxkfQ==")
    t("авто-режим base64", auto and auto[0][0] == "base64" and "CTF{hello_world}" in auto[0][1])

    failed = [n for n, ok in tests if not ok]
    for name, ok in tests:
        print(("PASS" if ok else "FAIL") + f"  {name}")
    print(f"\nИтог: {len(tests) - len(failed)}/{len(tests)}")
    return 0 if not failed else 1


def main():
    ap = argparse.ArgumentParser(description=f"Grimoire v{VERSION} — демон-расшифровщик")
    ap.add_argument("--run", type=int, help="номер режима (1-17)")
    ap.add_argument("text", nargs="?", help="шифротекст")
    ap.add_argument("--key", help="ключ (если нужен)")
    ap.add_argument("--selftest", action="store_true", help="прогнать самопроверку")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(selftest())
    if args.run is not None:
        if not args.text:
            print("Укажи шифротекст: grimoire.py --run <N> \"текст\" --key <ключ>")
            sys.exit(1)
        run_mode(args.run, args.text, args.key)
        return
    menu()


if __name__ == "__main__":
    main()
