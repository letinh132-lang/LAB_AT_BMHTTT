# Mở rộng DT032: kiểm tra chứng chỉ và chuỗi tin cậy

## Mục tiêu và đóng góp

Phần HTTPS ban đầu đánh giá redirect, HSTS, script HTTP trên HTTPS và chính sách TLS 1.3-only. Phần mở rộng kiểm tra thêm điều kiện xác thực danh tính website: chuỗi chứng chỉ dẫn về CA được chỉ định, hostname khớp SAN và thời hạn hiệu lực. Cảnh báo sắp hết hạn giúp chủ động xử lý trước khi dịch vụ gián đoạn.

Tên đề tài phù hợp với phần đã triển khai: **Xây dựng và đánh giá bộ kiểm tra tự động cấu hình HTTPS/TLS và chuỗi tin cậy WebPKI trong quy trình CI/CD**.

## Cài đặt và chạy

Chạy tại thư mục gốc dự án:

```powershell
python -m pip install -r requirements-webpki.txt
python -m pytest tests/test_webpki_extension.py -v
python -m tools.webpki_experiment --repeat 3 --gate
```

Kết quả mới được ghi riêng tại `06_Ket_qua_thuc_nghiem/webpki_extension/results.json` và `Bao_cao_mo_rong.md`. Kết quả audit cũ được giữ nguyên. Chứng chỉ và private key của thí nghiệm chỉ tồn tại trong thư mục tạm, không được xuất vào báo cáo.

Kiểm tra một dịch vụ TLS của bạn đang chạy trên loopback:

```powershell
python -m tools.webpki_audit --port 5543 --ca certs/localhost.crt --hostname localhost --warn-days 30 --gate --output 06_Ket_qua_thuc_nghiem/webpki_extension/target.json
```

Đích kết nối luôn là `127.0.0.1`; hostname chỉ dùng cho SNI và xác thực tên. Để kiểm tra nhiều dịch vụ local, gọi lệnh cho từng port và ghi mỗi kết quả ra file riêng. Công cụ chưa hỗ trợ quét website từ xa hoặc gom nhiều đích trong một lệnh.

## Chính sách và mã thoát

| Trạng thái | Ý nghĩa | Mã thoát probe khi có `--gate` |
|---|---|---:|
| ok | Chuỗi tin cậy, tên và hiệu lực hợp lệ; chưa chạm ngưỡng cảnh báo | 0 |
| warning | Chứng chỉ vẫn hợp lệ nhưng hết hạn trong 30 ngày, hoặc ngưỡng do người dùng đặt | 1 |
| violation | TLS verifier từ chối chứng chỉ; JSON ghi mã và lý do gốc | 1 |
| error | Kết nối thất bại hoặc không đánh giá được TLS | 2 |

Không có `--gate`, probe trả 0 cho kết quả đã đánh giá, kể cả warning/violation; error vẫn trả 2. Sai tham số hoặc file CA không hợp lệ làm lệnh thất bại.

Gate thí nghiệm có ý nghĩa khác gate triển khai: thí nghiệm PASS khi **mọi tình huống khớp nhãn**, bao gồm phát hiện đúng chứng chỉ lỗi. Nó không yêu cầu mọi server gieo lỗi đều an toàn. CI chạy cả kiểm thử hồi quy và thí nghiệm 3 lần; artifact được tải lên bằng bước upload đã có của workflow.

## Phương pháp đánh giá

16 tình huống: chứng chỉ hợp lệ trực tiếp; chuỗi có intermediate; hết hạn; chưa có hiệu lực; sai SAN; CA lạ; self-signed; thiếu intermediate; sắp hết hạn; ngoài ngưỡng cảnh báo; wildcard khớp; wildcard không khớp miền gốc; wildcard không khớp nhiều cấp; SAN hợp lệ dù CN khác; leaf hết hạn trong chuỗi đầy đủ; leaf sắp hết hạn trong chuỗi đầy đủ.

Mỗi server dùng socket TLS thật do Python phục vụ trên cổng động loopback. Client dùng `ssl.create_default_context` và bật xác thực hostname mặc định. Sau khi verifier từ chối, một kết nối không xác thực riêng chỉ đọc ngày tháng leaf để bổ sung bằng chứng; kết nối này không thay đổi kết luận tin cậy. Công cụ không đo thu hồi và không khẳng định nguyên nhân duy nhất khi một chứng chỉ có nhiều lỗi.

Nhãn được gieo trong bộ tạo chứng chỉ. Báo cáo ghi kết quả từng trường hợp, ma trận cảnh báo tổng hợp, lỗi vận hành và thời gian probe. Ba lần lặp không phải ba tập dữ liệu độc lập. Bộ này là kiểm thử nội bộ, chưa phải holdout độc lập. Chứng chỉ được kiểm tra với CA riêng của thí nghiệm, không đồng nghĩa được trình duyệt công cộng tin cậy.

## Quan hệ với bài báo và phần chưa thực hiện

Phần mở rộng đưa đề tài gần hơn với vai trò xác thực danh tính và chuỗi tin cậy trong bài báo của Grindal và cộng sự. Nó không tái lập số liệu thị phần CA, biểu quyết hay root store của tác giả.

Đã triển khai: probe WebPKI local, 16 tình huống, báo cáo Markdown/JSON, kiểm thử lỗi kết nối và bước CI. Chưa thực hiện: đánh giá Nginx/Apache, đối chiếu thực nghiệm ZAP/testssl.sh, giám sát định kỳ, CT/OCSP/CRL và bộ đánh giá độc lập. Các hướng này cần thí nghiệm riêng trước khi báo cáo kết quả.

Tham khảo triển khai: [Python ssl](https://docs.python.org/3/library/ssl.html) về xác thực chứng chỉ/hostname và `SSLCertVerificationError`; [Cryptography X.509](https://cryptography.io/en/stable/x509/reference/) về tạo chứng chỉ và thời hạn hiệu lực.
