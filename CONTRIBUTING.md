# Hướng Dẫn Đóng Góp (`api-guard-qa-suite`)

Cảm ơn bạn đã đóng góp cho **`api-guard-qa-suite`** — bộ kiểm thử dịch trái đa cổng cho API đa khách thuê, bảo mật `OWASP API Top 10`, `PactV4`, `OpenTelemetry` và lớp bảo vệ `MCPPolicyGuard`.

## 1. Thiết Lập Môi Trường Cục Bộ
Yêu cầu **Node.js 22+**:

```powershell
npm ci
```

## 2. Lệnh Kiểm Chứng Bắt Buộc
```powershell
npm run test:all
```

Hoặc chạy từng cổng riêng: `npm run typecheck`, `npm run test:unit`, `npm run test:api`, `npm run test:contract`, `npm run test:perf:local`.

## 3. Bất Biến & Quy Ước
- **Import ESM (`NodeNext`):** Mọi import tương đối trong tệp `.ts` bắt buộc có đuôi `.js` (ví dụ: `import { createSutApp } from "../sut/server.js"`).
- **Secret Hygiene:** Không đặt chuỗi JWT (`eyJ...`), `Bearer ...` hoặc literal secret dài `>= 8` ký tự trong `tests/`, `fixtures/`, `contracts/` (được kiểm tra bởi `tests/security/secret-hygiene.spec.ts`).
- **Pact & `$0` FOSS:** Đặt `PACT_DO_NOT_TRACK=true` khi chạy Pact; giữ 100% công cụ cục bộ/FOSS, không tích hợp SaaS trả phí.

## 4. Giấy Phép
Mọi đóng góp được phát hành theo **MIT License** (`LICENSE`).
