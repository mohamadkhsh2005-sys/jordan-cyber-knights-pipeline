# أدوات الفحص الأمني (Scanner Adapters)

## الأدوات المدمجة
- **Bandit**: لفحص كود Python وتحويل نتائجه إلى الصيغة الموحدة.
- **Trivy**: لفحص المكتبات والتبعيات والثغرات المعروفة (`trivy fs`).
- **TruffleHog**: لفحص الأسرار ضمن نطاق مجلد محدد (`filesystem`) مع تعطيل التحقق الخارجي المباشر (`--no-verification`) وإخفاء القيم السرية في المخرجات.

## نطاق فحص TruffleHog
- يفحص المسار المحدد (`filesystem`) فقط بدون فحص سجل Git الكامل افتراضياً.
- لا يتم حفظ القيمة السرية الخام في حقل `evidence`.

## جدول النتائج المتوقعة لعينات التقييم
| العينة (`evaluation/examples/`) | نوع الحالة | النتيجة المتوقعة |
| --- | --- | --- |
| `clean_code.py` | كود سليم | `status = completed` و `findings` فارغة (`[]`) |
| `unsafe_code.py` | استخدام خطر (`eval`) | `status = completed` وظهور نتيجة (`finding`) من الفحص |
| `fixed_code.py` | نسخة مصححة (`ast.literal_eval`) | `status = completed` وبدون تنبيه الخطر السابق |
| `vulnerable_requirements.txt` | مكتبة متأثرة بإصدار قديم | `status = completed` وظهور ثغرات المكتبات عبر Trivy |
| `dummy_secret_sample.txt` | عينة سر اختبارية غير فعالة | `status = completed` مع إخفاء أي قيمة سرية في المخرجات |س