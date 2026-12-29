# Chạy DT032 và xem biểu đồ

## Chạy từ VS Code

1. Mở thư mục `DT032_HTTPS_Security` trong VS Code.
2. Chọn **Terminal → New Terminal**, dùng PowerShell.
3. Chạy lệnh sau từ thư mục gốc dự án:

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\run_dt032_visualization.ps1
```

Lệnh sẽ tái lập các bảng từ hai snapshot TSO có sẵn, tạo biểu đồ, cập nhật kiểm kê nguồn, đo ứng dụng HTTPS cục bộ ba lượt, rồi dựng báo cáo HTML và Word. Nó không cần tải lại dữ liệu hay cài gói nếu interpreter đang chọn đã có các thư viện khóa trong `requirements-webpki-lock.txt`. Nếu VS Code báo thiếu gói, chọn interpreter Python đã có `PyYAML`, `cryptography`, `matplotlib`, `beautifulsoup4`, `lxml` và `Pillow`; môi trường `.venv` của dự án trước đây chưa có đủ gói.

Tuỳ chọn:

```powershell
# Dùng log live hiện có, không khởi động lại phép đo HTTPS
powershell -ExecutionPolicy Bypass -File .\tools\run_dt032_visualization.ps1 -SkipLiveMeasurement

# Chạy thêm unit test policy và kiểm tra tính toàn vẹn snapshot 2023
powershell -ExecutionPolicy Bypass -File .\tools\run_dt032_visualization.ps1 -RunTests
```

Phép đo lab chỉ bind loopback trên máy này. Chứng chỉ localhost tự ký được kiểm tra bằng verifier mặc định, nên handshake bị từ chối là kết quả cần giữ trong log; không cài chứng chỉ đó làm CA tin cậy và không tắt kiểm tra chứng chỉ.

## Sơ đồ toàn bộ luồng

```mermaid
flowchart TD
    A[Chạy script PowerShell trong VS Code] --> B{Chọn Python có đủ thư viện}
    B --> C[Snapshot lịch sử TSO<br/>commit 7de3895<br/>cutoff 2023-07-31 UTC]
    B --> D[Snapshot TSO hiện có<br/>commit 6f5526e]
    C --> E[Đọc YAML và PEM<br/>không chạy mã nguồn TSO]
    D --> E
    E --> F[Chuẩn hoá subject issuer serial validity]
    F --> G[Tính SHA-256 từ DER<br/>đối chiếu fingerprint nguồn]
    G --> H{PEM đọc được và hash khớp?}
    H -->|Có| I[roots_standardized.csv<br/>1.776 bản ghi]
    H -->|Lỗi| J[Ghi cảnh báo và manifest<br/>không âm thầm điền dữ liệu]
    I --> K[root_counts và Jaccard fingerprint]
    I --> L[Venn 7 vùng theo chứng chỉ]
    I --> M[Figure 12: mốc lịch sử<br/>thiếu năm để NA]
    I --> N[So membership 2023 với HEAD]
    K --> O[6 biểu đồ PNG]
    L --> O
    M --> O
    N --> O
    P[Bài báo + supplement + Word/slide<br/>kiểm kê nguồn thực có] --> Q[So số công bố và kết quả cũ<br/>gắn nhãn phân tích tổng hợp]
    P --> R[brand_mapping.csv<br/>UNVERIFIED nếu thiếu crosswalk]
    S[Ứng dụng lab HTTPS<br/>localhost + chứng chỉ lab] --> T[Đo 3 lượt<br/>HTTP redirect và TLS verifier mặc định]
    T --> U[raw_measurements.json<br/>observations.csv + server logs]
    O --> V[HTML report]
    Q --> V
    R --> V
    U --> V
    V --> W[DOCX report]
    V --> X[PDF rà soát được in riêng từ HTML]
    Y[pytest tùy chọn] --> Z[Policy unit tests<br/>và kiểm tra integrity dataset]
```

Hai nhánh giữ phạm vi tách biệt: số liệu trust store là chứng chỉ gốc lấy từ TSO; số liệu ứng dụng là phép đo cục bộ. Ba lượt lab là ba lần chạy cùng môi trường, không phải ba website độc lập.

## Mở biểu đồ và kết quả

```powershell
ii .\results\webpki_reproduction\figures
ii .\results\webpki_reproduction\DT032_WebPKI_Research_Report.html
ii .\results\webpki_reproduction\DT032_WebPKI_Research_Report.docx
```

| Hình | Nội dung | Cách đọc |
|---|---|---|
| `root_certificate_counts.png` | Số fingerprint chứng chỉ trong từng kho và snapshot | Đếm chứng chỉ, không phải CA-brand |
| `figure11_fingerprint_venn.png` | 7 vùng giao nhau Microsoft, Apple, Mozilla | Đếm fingerprint SHA-256, không so trực tiếp với brand counts công bố |
| `jaccard_heatmap_2023.png` | Jaccard theo fingerprint snapshot 2023 | Độ giao nhau tập chứng chỉ; không suy ra mức an toàn hay tương thích trình duyệt |
| `jaccard_heatmap_latest.png` | Jaccard fingerprint snapshot HEAD có sẵn | Các `date_fetched` khác nhau theo kho |
| `figure12_history.png` | Số chứng chỉ gốc theo các mốc lịch sử quan sát được | Năm thiếu dữ liệu để NA, không nội suy |
| `membership_changes.png` | Chứng chỉ giữ lại, thêm mới, vắng ở HEAD | Vắng mặt không đồng nghĩa chứng chỉ bị thu hồi |

Bảng chi tiết ở `roots_standardized.csv`, `figure11_venn.csv`, `jaccard_fingerprint.csv`, `figure12_history.csv`, `changes_2023_to_latest.csv` và `change_summary.csv`. Kết quả tính lại từ các tổng công bố trong bài báo được tách ở `figure11_published_aggregate_jaccard.csv` và `table2_published_aggregate_agreement.csv`; chúng không thay thế dữ liệu chứng chỉ gốc. Vì chưa có crosswalk của tác giả, đếm CA-brand trực tiếp vẫn `NOT_EVALUATED`.

Đầu ra phép đo ứng dụng ở `results\dt032_live_measurement\`: `raw_measurements.json` giữ từng lượt và lỗi TLS; `observations.csv` là bảng xem nhanh; `config.json` và `server_*.log` ghi cấu hình cùng stdout/stderr. Header HSTS và hành vi Mixed Content trong trình duyệt chưa được đánh giá trong lần đo hiện có.
