@echo off
rem ==================================================
rem  Bitcoin Address GPU - меню запуска gen_gpu.py
rem  Программа создана ТОЛЬКО для ознакомления.
rem  Корыстное использование и взлом Bitcoin запрещены.
rem ==================================================
chcp 65001 >nul
setlocal EnableDelayedExpansion
title Bitcoin Address GPU

:menu
cls
echo ============================================================
echo    gen_gpu.py - генератор Bitcoin-адресов (CUDA)
echo    Только для ознакомления. Корыстное использование и взлом
echo    Bitcoin запрещены.
echo ============================================================
echo.
echo    1. Быстрый тест          (1000,  pkh_c -^> test.txt)
echo    2. 1 млн                 (pkh_c,psh_c, WIF compressed)
echo    3. 10 млн                (pkh_c,psh_c, WIF compressed)
echo    4. Все legacy-типы       (pkh_c,pkh_u,psh_c,psh_u, 1 млн)
echo    5. Все типы + bech32     (5 типов, WIF both, 1 млн)
echo    6. Большой прогон        (100 млн, пакет 512k, части по 1 ГБ)
echo    7. Только адреса         (без WIF и priv_hex - КЛЮЧИ БУДУТ УТЕРЯНЫ)
echo    8. Без priv_hex          (WIF сохраняется, колонки priv_hex нет)
echo    9. Свои параметры        (ввод вручную)
echo.
echo    0. Выход
echo.
choice /c 1234567890 /n /m "Выбор: "
if errorlevel 10 goto end
if errorlevel 9 goto custom
if errorlevel 8 set "ARGS=1000000 -t pkh_c,psh_c -w c -n -o addresses" & goto launch
if errorlevel 7 goto onlyaddr
if errorlevel 6 set "ARGS=100000000 -t pkh_c,psh_c -w c -b 524288 -s 1024 -o addresses" & goto launch
if errorlevel 5 set "ARGS=1000000 -t pkh_c,pkh_u,psh_c,psh_u,b32 -w both -o addresses" & goto launch
if errorlevel 4 set "ARGS=1000000 -t pkh_c,pkh_u,psh_c,psh_u -w c -o addresses" & goto launch
if errorlevel 3 set "ARGS=10000000 -t pkh_c,psh_c -w c -o addresses" & goto launch
if errorlevel 2 set "ARGS=1000000 -t pkh_c,psh_c -w c -o addresses" & goto launch
set "ARGS=1000 -t pkh_c -w c -o test"
goto launch

:onlyaddr
echo.
echo  ВНИМАНИЕ: без WIF и priv_hex приватные ключи
echo  будут утеряны безвозвратно.
choice /c yn /n /m "Продолжить? [y/n]: "
if errorlevel 2 goto menu
set "ARGS=1000000 -t pkh_c,psh_c -w none -n -o addresses"
goto launch

:launch
echo.
echo  Запуск: python gen_gpu.py %ARGS%
echo.
python gen_gpu.py %ARGS%
echo.
echo  Готово. Нажмите любую клавишу...
pause >nul
goto menu

:custom
cls
echo ============================================================
echo    9. Свои параметры
echo ============================================================
echo.
set "C_TOTAL=1000000"
set "C_TYPES=pkh_c,psh_c"
set "C_WIF=c"
set "C_BITS="
set "C_PRIV=y"
set "C_OUT=addresses"
set "C_SPLIT=0"

set "INP="
set /p "INP=Количество адресов [%C_TOTAL%]: "
if not "%INP%"=="" set "C_TOTAL=%INP%"

echo.
set "INP="
set /p "INP=Типы (pkh_c,pkh_u,psh_c,psh_u,b32) [%C_TYPES%]: "
if not "%INP%"=="" set "C_TYPES=%INP%"

echo.
set "INP="
set /p "INP=WIF (c/u/both/none) [%C_WIF%]: "
if not "%INP%"=="" set "C_WIF=%INP%"

echo.
set "INP="
set /p "INP=Биты (например 60 или 55-70, пусто - весь диапазон) [%C_BITS%]: "
if not "%INP%"=="" set "C_BITS=%INP%"

echo.
echo  Писать колонку priv_hex? y - да, n - нет (WIF сохраняется).
if /i "%C_WIF%"=="none" echo  ВНИМАНИЕ: при WIF none и без priv_hex ключи будут утеряны безвозвратно.
set "INP="
set /p "INP=y/n [%C_PRIV%]: "
if not "%INP%"=="" set "C_PRIV=%INP%"
if /i "%C_PRIV%"=="n" (set "C_NFLAG=-n") else (set "C_NFLAG=")

echo.
set "INP="
set /p "INP=Имя выходного файла (без расширения) [%C_OUT%]: "
if not "%INP%"=="" set "C_OUT=%INP%"

echo.
echo  Разбивка выходного файла по объёму:
echo  0 - один файл, N - части не больше N МБ (out1.txt, out2.txt, ...).
set "INP="
set /p "INP=Макс. размер части, МБ [%C_SPLIT%]: "
if not "%INP%"=="" set "C_SPLIT=%INP%"

set "ARGS=%C_TOTAL% -t %C_TYPES% -w %C_WIF% -o %C_OUT%"
if not "%C_BITS%"=="" set "ARGS=%ARGS% --bits %C_BITS%"
if not "%C_NFLAG%"=="" set "ARGS=%ARGS% -n"
if not "%C_SPLIT%"=="0" set "ARGS=%ARGS% -s %C_SPLIT%"

echo.
echo  Запуск: python gen_gpu.py %ARGS%
echo.
python gen_gpu.py %ARGS%
echo.
echo  Готово. Нажмите любую клавишу...
pause >nul
goto menu

:end
endlocal
