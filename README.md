# VaultShare

خدمة ويب لمشاركة الملاحظات السرية عبر رابط يُكشف مرة واحدة ثم يُستهلك تلقائياً، مع Envelope encryption، ومصنّف حساسية استشاري، وسجل تدقيق بدون نص صريح.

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
