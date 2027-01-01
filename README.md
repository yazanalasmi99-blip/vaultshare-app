# VaultShare

خدمة ويب لمشاركة الملاحظات السرية عبر رابط يُكشف مرة واحدة ثم يُستهلك تلقائياً، مع تشفير Envelope Encryption، ومصنّف حساسية استشاري، وسجل تدقيق بدون نص صريح.

- **Live Deployment:** `https://vaultshare-app.onrender.com`
- **Database:** Neon PostgreSQL

## 1. Security (STRIDE & Cryptography)

### STRIDE Threat Model
| Threat | Impact / Risk | Mitigation in VaultShare |
| :--- | :--- | :--- |
| Spoofing | انتحال حساب مرسل أو إساءة استخدام الجلسات | مصادقة حسابات مع تجزئة كلمات المرور و`HttpOnly` / `Secure` / `SameSite` session cookies |
| Tampering | تعديل نص مشفر أو تجاوز صلاحيات الإلغاء | Authenticated encryption (envelope encryption) وفحص ملكية الملاحظة عند الإلغاء |
| Repudiation | إنكار إنشاء أو كشف أو إلغاء ملاحظة | جدول `audit_events` لتسجيل الأحداث دون تخزين نصوص صريحة |
| Information Disclosure | تسرب الأسرار عبر السجلات، المعاينات، أو Referrer | عدم تخزين plaintext في قاعدة البيانات، `Referrer-Policy: no-referrer`، `Cache-Control: no-store`، `X-Robots-Tag: noindex`، CSP، وتدفق كشف من خطوتين |
| Denial of Service | إغراق نقاط الإنشاء أو الكشف | Rate limiting على الإنشاء والكشف، وتنظيف محدود للمنتهي الصلاحية أثناء الطلب |
| Elevation of Privilege | إلغاء ملاحظة يملكها مستخدم آخر أو تنفيذ بدون CSRF | التحقق من `owner_id` وفرض CSRF tokens على النماذج/العمليات الحساسة |

### Encryption & Key Handling
- **Envelope Encryption:** توليد مفتاح بيانات لكل ملاحظة، تشفير الملاحظة، ثم تغليف مفتاح البيانات بمفتاح رئيسي (`MASTER_KEY`) مع `key_id` لدعم التدوير.
- **Tokens:** توليد رموز عشوائية آمنة وتخزين `token_hash` (SHA-256) فقط دون حفظ الرمز الخام.
- **What the server cannot see/store:** لا توجد أعمدة plaintext للملاحظات في قاعدة البيانات، ولا تُسجّل الأسرار في الـ logs.
- **Key Rotation & Backup:** فقدان `MASTER_KEY` يجعل الملاحظات غير قابلة لفك التشفير؛ يجب حفظه في متغيرات البيئة وتوثيق النسخ الاحتياطي وإعادة التغليف.

## 2. Architecture

### Components
- **Backend:** FastAPI + Jinja2
- **Data Layer:** SQLAlchemy + Alembic + Neon PostgreSQL
- **AI Advisor:** مصنّف استشاري (character n-gram TF-IDF + Logistic Regression مقارنةً بـ regex baseline) لتنبيه المرسل واقتراح مدة انتهاء أقصر دون حظر الإرسال أو تسجيل النص

### ERD (Conceptual)
- `users`: `id`, credentials/password hash, timestamps
- `notes`: `id`, `owner_id` (FK -> `users.id`), `token_hash`, `ciphertext`, `wrapped_key`, `key_id`, `expires_at`, `consumed_at`, `revoked_at`
- `audit_events`: `id`, `actor_id`/`owner_id`, `note_id`, `event_type`, `created_at` (no plaintext)

### Two-Step Redemption Sequence
1. المستلم يفتح الرابط (`GET`) -> تظهر صفحة فيها زر **Reveal** (لمنع استهلاك الرابط بواسطة معاينات تطبيقات المراسلة).
2. المستلم يضغط **Reveal** (`POST`) -> معاملة واحدة في PostgreSQL تستخدم قفلاً/تحديثاً ذرياً (`SELECT ... FOR UPDATE` أو `UPDATE ... WHERE consumed_at IS NULL RETURNING`) مع مقارنة صلاحية الانتهاء بـ UTC على الخادم.
3. الطلب الأول ينجح (`200`) ويعيد السر مرة واحدة؛ أي طلب متزامن أو لاحق يحصل على استجابة موحدة لرابط غير صالح/مستهلك/منتهي.

## 3. API Overview
- `POST /api/notes`: إنشاء ملاحظة مشفرة مع صلاحية (من 10 دقائق إلى 7 أيام) ورمز مرور اختياري.
- `GET /notes/{token}`: صفحة الكشف ذات الخطوتين (زر Reveal).
- `POST /api/notes/{token}/reveal`: تنفيذ الكشف الذري لمرة واحدة مع استجابة موحدة للرابط غير الصالح أو المستهلك أو المنتهي.
- `POST /api/classify`: تصنيف استشاري لحساسية النص دون تسجيله.
- نقاط إدارة/إلغاء الملاحظات للمالك (مع التحقق من الملكية وCSRF tokens).
  ## 4. Deployment & Verification

### Environment Variables (Render)
- `DATABASE_URL` (Neon PostgreSQL connection string)
- `MASTER_KEY` (Master key for envelope encryption / data-key wrapping)
- `SESSION_SECRET` (Session signing secret)

### Migrations & Restart Verification
```bash
alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port $PORT
```
## Database Migrations (Alembic)

- Initial schema migration is in `alembic/versions/0001_initial_schema.py` (with `alembic.ini` and `alembic/env.py`).
- Core tables (`users`, `notes`, `audit_events`) already exist in Neon PostgreSQL, so Render starts with `uvicorn app.main:app --host 0.0.0.0 --port $PORT`.
- On a fresh database, run `alembic upgrade head`. To sync an existing database without recreating tables, run `alembic stamp head`.
