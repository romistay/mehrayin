# مهرآئین — وب‌سایت و پنل مدیریت

## محتویات
- وب‌سایت فارسی و فرم ثبت درخواست
- پنل مدیریت با ورود مدیر
- ذخیره درخواست‌ها در PostgreSQL
- نشست ورود مدیر در PostgreSQL

## متغیرهای محیطی Web Service
- `DATABASE_URL`: آدرس اتصال داخلی PostgreSQL
- `SESSION_SECRET`: رشته تصادفی محرمانه حداقل ۳۲ کاراکتر
- `ADMIN_USERNAME`: نام کاربری مدیر
- `ADMIN_PASSWORD_HASH`: هش bcrypt رمز مدیر
- `NODE_ENV`: مقدار `production`

برای تولید هش رمز روی رایانه دارای Node.js:
```bash
node -e "require('bcryptjs').hash('A-STRONG-UNIQUE-PASSWORD',12).then(console.log)"
```
خروجی را به‌عنوان `ADMIN_PASSWORD_HASH` تنظیم کنید. رمز واقعی را در GitHub یا کد قرار ندهید.

## استقرار در Render
1. یک PostgreSQL ایجاد و Internal Database URL را بردارید.
2. یک Web Service از مخزن GitHub بسازید.
3. Build Command: `npm install`
4. Start Command: `npm start`
5. متغیرهای محیطی بالا را تنظیم و Deploy کنید.
6. مسیر `/api/health` باید پاسخ `{"status":"ok","service":"mehrayin"}` بدهد.

## هشدار
این پروژه آماده اتصال است، اما هنوز Deploy نشده و هیچ پایگاه داده‌ای ایجاد نشده است. پلن رایگان Render تضمین نگهداری دائمی داده یا uptime نمی‌دهد. پیش از دریافت اطلاعات واقعی مشتریان، هزینه، پشتیبان‌گیری و دوره نگهداری پایگاه داده را بررسی کنید.

## امنیت و حریم خصوصی
رمز مدیر به شکل bcrypt hash نگهداری می‌شود؛ کوکی نشست HttpOnly و در production امن است؛ مسیرهای مدیریت نیازمند ورود هستند. پیش از بهره‌برداری واقعی، بکاپ منظم، سیاست حفظ و حذف اطلاعات، رضایت مشتری و امکانات تکمیلی امنیتی باید بررسی شوند.
