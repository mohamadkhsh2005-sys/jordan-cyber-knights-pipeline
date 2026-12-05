# توثيق لوحة النتائج (Dashboard Documentation)

## 1. نظرة عامة (Overview)
تم بناء لوحة النتائج باستخدام **Jinja2** و **Bootstrap 5** داخل مجلد `dashboard/`. 
تتكون اللوحة من ثلاث صفحات أساسية تستقبل البيانات من واجهات Flask (التي تعدها الزميلة ضحى) أو من البيانات الوهمية (Mock Data) الحالية، وتقوم بعرضها بشكل مرئي وفعال.

## 2. هيكل الملفات (File Structure)
```text
dashboard/
├── templates/
│   ├── base.html          # القالب الأساسي (Navbar + Layout)
│   ├── summary.html       # صفحة الملخص
│   ├── runs.html          # صفحة التشغيلات
│   └── run_details.html   # صفحة تفاصيل التشغيل
├── static/
│   └── css/
│       └── style.css      # تنسيقات مخصصة (ألوان الشدات، إلخ)
└── mock_data/
    ├── runs.json          # بيانات وهمية للتشغيلات
    └── run_details.json   # بيانات وهمية لتفاصيل التشغيل