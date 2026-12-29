# Hướng dẫn tái lập dữ liệu WebPKI của DT032

## Phạm vi và nguồn

Đây là phần tái lập dữ liệu root store độc lập với thí nghiệm bốn chính sách HTTPS của ứng dụng. Dữ liệu nguồn là kho công khai Trust Stores Observatory của Alban Diquet, với toàn bộ lịch sử Git có sẵn trong bản sao dự án. Mã của kho nguồn không được chạy.

- Snapshot lịch sử: commit `7de3895497975d8d1b4617d9426f642251d52355`, commit time `2023-07-30T00:18:00Z`; chọn commit first-parent mới nhất không muộn hơn `2023-07-31T00:00:00Z`.
- Snapshot nhánh mặc định có sẵn: commit `6f5526e2eb22ee5834914c85801a2a326e5a19c9`, commit time `2026-11-22T05:28:03Z`.
- Mỗi YAML có ngày `date_fetched` riêng. Commit chung không biến ngày thu thập của các nền tảng thành một ngày duy nhất.
- SHA-256 của từng YAML, URL cố định theo commit, số dòng, lỗi PEM và kiểm tra SHA-256 DER nằm trong `results/webpki_reproduction/source_manifest.csv` và `roots_standardized.csv`.
- Gói bổ sung được giao kèm chỉ có tệp LaTeX và lớp trình bày. Bảng ánh xạ CA-brand của tác giả chưa được tìm thấy; `brand_mapping.csv` vì thế để mọi dòng ở trạng thái `UNVERIFIED` và không ánh xạ theo trường Organization.

## Cài đặt và tái tạo

Trong PowerShell tại thư mục gốc `DT032_HTTPS_Security`:

```powershell
python -m pip install -r requirements-webpki-lock.txt
python -m tools.fetch_webpki_sources --destination paper_reproduction/downloads
python -m tools.webpki_repro_pipeline
python -m tools.plot_webpki_results
python -m tools.inventory_dt032_sources
python -m tools.build_dt032_report_html
python -m tools.export_report_docx
$env:DT032_TRUST_STORE_DIR = (Resolve-Path 'paper_reproduction/trust_stores_2023/trust_stores').Path
python -m pytest tests/test_webpki_paper_reproduction.py -q
Remove-Item Env:DT032_TRUST_STORE_DIR
```

`fetch_webpki_sources` tạo bản clone Git đầy đủ, chọn commit lịch sử theo quy tắc nêu trên, lấy HEAD nhánh mặc định tại lần tải và ghi manifest kèm SHA-256 của các archive. Nếu Git hoặc mạng lỗi, script dừng với `SOURCE_FETCH_ERROR` cùng stderr; không thay bằng ZIP “latest” làm dữ liệu lịch sử. Không chạy mã trong checkout vừa tải.

Các bảng/ảnh sinh trong `results/webpki_reproduction/`:

- `roots_standardized.csv`: bản ghi chứng chỉ có DER SHA-256, subject, issuer, serial, ngày hiệu lực và đường dẫn dữ liệu. Trust-store membership không tự chứng minh TLS server authorization.
- `root_counts.csv`, `jaccard_fingerprint.csv`: đếm chứng chỉ và Jaccard theo fingerprint.
- `figure11_venn.csv`, `figures/figure11_fingerprint_venn.png`: giao nhau theo chứng chỉ. Bài báo đếm CA-brand, do đó hai đơn vị được giữ riêng.
- `figure11_published_aggregate_jaccard.csv`, `table2_published_aggregate_agreement.csv`: phép tính thứ cấp từ các tổng số đã công bố; không phải tái lập dữ liệu dòng của tác giả.
- `figure12_history.csv` và `figures/figure12_history.png`: mỗi năm lấy commit first-parent cuối năm; trước mốc có dữ liệu là `NA`, không nội suy.
- `changes_2023_to_latest.csv`, `change_summary.csv`: thay đổi membership quan sát được. Vắng khỏi snapshot mới không được gọi là thu hồi.
- `research_source_inventory.csv`: hiện diện/thiếu của PDF, DOCX, slide, supplement và Excel.
- `DT032_WebPKI_Research_Report.html/.docx`: báo cáo tiếng Việt 25 mục, kèm bảng/biểu đồ; DOCX được đóng gói OOXML cục bộ.
- `DT032_WebPKI_Research_Report_review.pdf`: bản in từ HTML để rà soát bố cục (25 trang; không phải bản xuất từ Word).

## Kiểm tra ứng dụng cục bộ

`python -m tools.measure_live_https_lab --repeat 3` đo ứng dụng chỉ trên loopback. HTTPS dùng xác minh chứng chỉ mặc định; khi chứng chỉ localhost bị từ chối, bước đó được ghi `NOT_EVALUATED` và không thử lại với xác minh tắt. Bản ghi hiện có ở `results/dt032_live_measurement/`, kèm JSON thô, CSV, cấu hình và log tiến trình. HSTS và hành vi Mixed Content trong trình duyệt cần một phép đo hợp lệ qua TLS; không suy từ mã nguồn hay từ ba lượt HTTP.

## Lưu ý môi trường

Trong môi trường triển khai này `pip` không tìm thấy các gói trên index cấu hình. Phân tích đã chạy bằng Python hệ thống nơi các phiên bản trong lockfile đã có sẵn; thao tác cài vào `.venv` không thành công. Docker Engine không khởi động được do quyền mở service `com.docker.service`; phép đo local HTTPS Lab vì thế chạy trực tiếp bằng Python và chỉ bind `127.0.0.1`. Không có phép quét website bên ngoài.

Hai checkout TSO có giấy phép MIT (LICENSE lịch sử năm 2018 và checkout hiện có năm 2025); khi phân phối lại nội dung thuộc phạm vi giấy phép phải giữ thông báo bản quyền và điều khoản. Dữ liệu PEM vẫn ở checkout nguồn và không được sao chép vào thư mục kết quả. Bản DOCX đã kiểm tra tính hợp lệ OOXML và có 25 phần, 10 bảng, 5 hình; số trang được xác nhận bằng PDF in từ HTML. Tự động hóa Microsoft Word bị treo khi mở HTML nên phân trang trong Word chưa được kiểm chứng bằng chính Word.
