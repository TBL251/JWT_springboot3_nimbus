# Demo JWT Spring Boot 3 dùng Nimbus JOSE + JWT

Bài tập thực hành xác thực JWT trên Spring Boot 3 và Spring Security 6 (môn Lập trình Web WEBPR330479 - HCMUTE), thay thế thư viện JJWT (`io.jsonwebtoken`) bằng `com.nimbusds:nimbus-jose-jwt` và bổ sung quản lý vòng đời token (làm mới token và thu hồi token) trong cơ sở dữ liệu.

## Chức năng đã cài đặt

- Đăng ký (`POST /auth/signup`) và đăng nhập (`POST /auth/login`) bằng mật khẩu mã hóa BCrypt trên chuỗi bộ lọc Spring Security 6 không lưu phiên (stateless).
- Ký và xác thực JWT bằng thư viện Nimbus JOSE + JWT (`SignedJWT`, `JWSHeader`, `JWTClaimsSet`, `MACSigner`, `MACVerifier`, kiểm tra bắt buộc thuật toán `HS256` cùng các claim `jti`, `iss`, `exp`, `type`).
- Lưu trữ token trong bảng `tokens` (`Token` và `TokenRepository`) cho cả hai loại `ACCESS` và `REFRESH` với các trạng thái `jti`, `revoked`, `expired`, `expires_at`.
- Làm mới token có xoay vòng (`POST /auth/refresh`): xác thực chữ ký và trạng thái trong cơ sở dữ liệu, thu hồi refresh token cũ và cấp cặp access/refresh token mới.
- Thu hồi token: thu hồi một token cụ thể (`POST /auth/revoke`), đăng xuất và thu hồi phiên hiện tại (`POST /auth/logout`), thu hồi toàn bộ token đang hoạt động của người dùng (`POST /auth/revoke-all`), và xem danh sách token trong cơ sở dữ liệu (`GET /auth/tokens`).
- Các API người dùng được bảo vệ (`GET /users/me`, `GET /users/`) và giao diện Thymeleaf + jQuery AJAX (`/login`, `/user/profile`).
- Xử lý ngoại lệ tập trung trả về định dạng `ProblemDetail` (`401` khi sai thông tin đăng nhập hoặc token không hợp lệ/hết hạn/đã thu hồi, `403` khi tài khoản bị khóa hoặc không có quyền, `400` khi dữ liệu đầu vào không hợp lệ).

## Danh sách API

| Phương thức | Đường dẫn | Xác thực | Mô tả |
| --- | --- | --- | --- |
| POST | `/auth/signup` | Công khai | Đăng ký tài khoản (`email`, `password`, `fullName`, tùy chọn `images`) |
| POST | `/auth/login` | Công khai | Đăng nhập và nhận cặp `token` (access) cùng `refreshToken` |
| POST | `/auth/refresh` | Công khai | Đổi `refreshToken` hợp lệ lấy cặp token mới và thu hồi token cũ |
| POST | `/auth/revoke` | Công khai (cần token có chữ ký hợp lệ) | Thu hồi một token (`{ "token": "..." }` hoặc header `Authorization: Bearer ...`) |
| POST | `/auth/logout` | Bearer Access Token | Thu hồi access token hiện tại và `refreshToken` gửi kèm (nếu có) |
| POST | `/auth/revoke-all` | Bearer Access Token | Thu hồi toàn bộ access token và refresh token đang hoạt động của tài khoản |
| GET | `/auth/tokens` | Bearer Access Token | Xem danh sách token của tài khoản lưu trong cơ sở dữ liệu |
| GET | `/users/me` | Bearer Access Token | Trả về thông tin người dùng đang đăng nhập |
| GET | `/users/` | Bearer Access Token | Trả về danh sách toàn bộ người dùng |

## Cách chạy dự án

Yêu cầu Java 21 (dự án dùng sẵn Maven Wrapper `3.9.9`).

Chạy với MySQL mặc định (cấu hình tại `src/main/resources/application.properties`, cổng `8005`):

```bash
./mvnw spring-boot:run
```

Chạy nhanh với cơ sở dữ liệu H2 trong bộ nhớ (không cần cài MySQL):

- Trên Linux/macOS/Git Bash:

```bash
./mvnw spring-boot:run -Dspring-boot.run.profiles=h2
```

- Trên Windows PowerShell:

```powershell
.\mvnw.cmd spring-boot:run "-Dspring-boot.run.profiles=h2"
```

- Trên IntelliJ IDEA: mở `Run/Debug Configurations` cho `vn.iotstar.JwtSpringboot3Application`, điền `--spring.profiles.active=h2` vào ô `Program arguments` (hoặc `h2` vào `Active profiles`) rồi bấm `Run`.

Sau khi khởi động trên cổng `8005`:

- Giao diện đăng nhập và quản lý token: `http://localhost:8005/login`
- Giao diện H2 Console (khi chạy profile `h2`): `http://localhost:8005/h2-console` với `JDBC URL` là `jdbc:h2:mem:jwt_springboot3`, `User Name` là `sa`, mật khẩu để trống.

Chạy kiểm thử tích hợp:

```bash
./mvnw test
```
