@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
title Grimoire - демон-расшифровщик
cd /d "%~dp0"

set PYCMD=
where python >nul 2>nul && set PYCMD=python
if not defined PYCMD where py >nul 2>nul && set PYCMD=py
if not defined PYCMD (
    echo Python не найден! Установи его с python.org
    pause
    exit /b 1
)

:menu
cls
echo  ══════════════════════════════════════════════
echo    GRIMOIRE - демон-расшифровщик
echo  ══════════════════════════════════════════════
echo    1. Авто-режим             10. Цезарь с ключом
echo    2. Base64                 11. Цезарь - взлом
echo    3. Base32                 12. ROT13
echo    4. Hex                    13. Виженер с ключом
echo    5. ASCII-числа            14. Виженер - взлом
echo    6. URL                    15. XOR с ключом
echo    7. Морзе                  16. XOR - перебор
echo    8. Реверс                 17. Частотный анализ
echo    9. Атбаш                   0. Выход
echo  ══════════════════════════════════════════════
set "choice="
set "keyarg="
set /p "choice=Выбор: "
if not defined choice goto menu
if "!choice!"=="0" exit /b 0

if "!choice!"=="10" set /p "key=Ключ - сдвиг (число): " && set "keyarg=--key !key!"
if "!choice!"=="13" set /p "key=Ключ (буквенный): " && set "keyarg=--key !key!"
if "!choice!"=="15" set /p "key=Ключ (строковый): " && set "keyarg=--key !key!"

set "ctext="
set /p "ctext=Шифротекст (правый клик - вставка): "
if not defined ctext goto menu

%PYCMD% grimoire.py --run !choice! "!ctext!" !keyarg!
echo.
pause
goto menu
