@echo off
REM AgenticScanner - Windows Setup Script
REM Otomatik kurulum scripti (Windows)

echo ============================================
echo   AgenticScanner - Kurulum Scripti
echo ============================================
echo.

REM Check Python
echo [1/5] Python kontrol ediliyor...
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo   Python 3.10+ gerekli! Lutfen Python yukleyin.
    exit /b 1
)
python --version
echo   Python bulundu

REM Create virtual environment
echo [2/5] Virtual environment olusturuluyor...
if not exist ".venv" (
    python -m venv .venv
    echo   .venv olusturuldu
) else (
    echo   .venv zaten mevcut
)

call .venv\Scripts\activate.bat

REM Install dependencies
echo [3/6] Python paketleri yukleniyor...
pip install --upgrade pip wheel setuptools >nul 2>&1
pip install -e .
echo   Paketler yuklendi

REM Install Playwright
echo [4/6] Playwright browser kuruluyor...
playwright install chromium >nul 2>&1
if %errorlevel% equ 0 (
    echo   Chromium yuklendi
) else (
    echo   Playwright chromium yuklenemedi (opsiyonel)
)

REM Create .env
echo [5/6] Konfigurasyon dosyasi...
if not exist ".env" (
    copy .env.example .env >nul
    echo   .env dosyasi olusturuldu.
    echo   API keylerini ekleyin: notepad .env
    echo.
    echo   Ucretsiz API Key'ler:
    echo     Gemini: https://aistudio.google.com/app/apikey
    echo     Groq:   https://console.groq.com/keys
) else (
    echo   .env zaten mevcut
)

REM Create reports directory
if not exist "reports" mkdir reports

REM Check tools
echo [6/6] Sistem araclari kontrol ediliyor...
echo   Not: Kali Linux araclari Windows'ta WSL ile kullanilabilir.
echo   WSL kurulumu: wsl --install
echo.

where nmap >nul 2>&1 && echo   + nmap bulundu || echo   - nmap bulunamadi
where curl >nul 2>&1 && echo   + curl bulundu || echo   - curl bulunamadi

echo.
echo ================================
echo   Kurulum tamamlandi!
echo ================================
echo.
echo Kullanim:
echo   .venv\Scripts\activate.bat
echo   agenticscanner status
echo   agenticscanner scan ^<target^>
echo   agenticscanner scan ^<target^> --profile quick
echo   agenticscanner ai       (interactive AI chat)
echo.
echo Onemli: Ilk kullanimdan once .env dosyasina en az 1 API key ekleyin!
echo.
echo WSL onerisi: Kali Linux araclari icin WSL kullanabilirsiniz:
echo   wsl --install -d kali-linux
echo.
pause
