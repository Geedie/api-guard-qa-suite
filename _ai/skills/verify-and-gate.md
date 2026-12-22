# Skill: Verify & Gate (`api-guard-qa-suite`)

## Mục tiêu
Đảm bảo mọi thay đổi trong `api-guard-qa-suite` không vi phạm ESM `NodeNext`, không lộ secret, đóng gói `dist/` sạch và vượt qua các cổng kiểm soát.

## Lệnh kiểm chứng (Windows PowerShell)
```powershell
cd api-guard-qa-suite
$env:PACT_DO_NOT_TRACK = "true"
npm run lint
npm run test:unit
npm run verify:pack
npm run test:drift
npm run test:all
```
