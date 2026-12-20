@echo off
chcp 65001 >nul
cd /d "%~dp0"
where node >nul 2>nul || (echo Спочатку встановіть Node.js 18 або новіший: https://nodejs.org/ & pause & exit /b 1)
if not exist node_modules\web-push\package.json (
  echo Встановлення залежностей...
  call npm install
  if errorlevel 1 (echo Не вдалося встановити залежності. Перевірте інтернет-з'єднання. & pause & exit /b 1)
)
if not exist .env echo Увага: створіть .env з ALERTS_TOKEN для отримання даних alerts.in.ua.
echo Запуск застосунку...
call npm start
pause
