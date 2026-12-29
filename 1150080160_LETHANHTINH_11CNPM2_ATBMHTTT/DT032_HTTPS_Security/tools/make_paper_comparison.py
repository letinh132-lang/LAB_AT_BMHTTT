"""Generate measured charts and a Vietnamese Markdown comparison, offline."""
import json
import statistics
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / '07_Bao_cao_Slide/So_sanh_bai_bao'
ASSETS = OUT / 'assets'
SOURCE = ROOT / '06_Ket_qua_thuc_nghiem/security_audit'


def main():
    ASSETS.mkdir(parents=True, exist_ok=True)
    data = json.loads((SOURCE / 'summary.json').read_text(encoding='utf-8'))
    runs = [json.loads((SOURCE / f'run_{i:02}.json').read_text(encoding='utf-8')) for i in range(1, 4)]
    for run, summary in zip(runs, data['all_runs']):
        assert run['metrics'] == summary['metrics']
        assert run['total_duration_sec'] == summary['duration_sec']
    durations = [r['total_duration_sec'] for r in runs]
    mean, sd = statistics.mean(durations), statistics.stdev(durations)
    assert abs(mean - data['mean_runtime_sec']) < .0001
    assert abs(sd - data['std_runtime_sec']) < .0001
    plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 11, 'axes.spines.top': False, 'axes.spines.right': False})
    blue, teal = '#4987b6', '#315c5d'

    def save(fig, name):
        fig.savefig(ASSETS / name, dpi=180, bbox_inches='tight', facecolor='white')
        plt.close(fig)

    totals = {k: sum(r['metrics'][k] for r in runs) for k in ['TP', 'TN', 'FP', 'FN']}
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.pie([totals['TP'], totals['TN']], labels=['TP: 12', 'TN: 12'], autopct='%1.0f%%', colors=[blue, teal], startangle=90)
    ax.set_title('DT032: Cơ cấu kết quả phân loại (24 lượt kiểm tra)')
    fig.text(.5, .02, 'FP = 0; FN = 0. Ba lần lặp trên cùng 8 trường hợp.', ha='center')
    save(fig, '01_co_cau_ket_qua.png')

    keys = list(runs[0]['results'][0]['findings'])
    labels = ['Redirect', 'HSTS', 'HTTP script\ntrên HTTPS', 'TLS 1.3-only']
    fig, ax = plt.subplots(figsize=(9, 5))
    x = np.arange(4)
    for offset, mode, color, title in [(-.18, 'vulnerable', blue, 'Vulnerable'), (.18, 'hardened', teal, 'Hardened')]:
        values = [sum(next(v for v in r['results'] if v['mode'] == mode)['findings'][k] for r in runs) for k in keys]
        bars = ax.bar(x + offset, values, .36, label=title, color=color)
        ax.bar_label(bars, padding=4)
    ax.set(xticks=x, xticklabels=labels, ylabel='Số lần phát hiện vi phạm / 3 lần chạy', ylim=(0, 3.8), yticks=[0, 1, 2, 3], title='DT032: Vi phạm trước và sau hardening')
    ax.legend(loc='upper right')
    save(fig, '02_vi_pham_theo_chinh_sach.png')

    fig, ax = plt.subplots(figsize=(9, 5))
    for mode, color in [('vulnerable', blue), ('hardened', teal)]:
        vals = [next(v for v in r['results'] if v['mode'] == mode)['duration_sec'] for r in runs]
        ax.plot([1, 2, 3], vals, 'o-', color=color, label=mode.capitalize())
    ax.plot([1, 2, 3], durations, 'o-', color='#606976', label='Tổng hai chế độ')
    for i, value in enumerate(durations, 1):
        ax.annotate(f'{value:.4f}', (i, value), xytext=(0, 8), textcoords='offset points', ha='center')
    ax.set(xticks=[1, 2, 3], xlabel='Lần chạy lặp', ylabel='Thời gian (giây)', ylim=(0, 14), title='DT032: Thời gian detector qua 3 lần chạy')
    ax.legend(loc='center right')
    ax.grid(axis='y', alpha=.2)
    save(fig, '03_thoi_gian.png')

    fig, axes = plt.subplots(1, 2, figsize=(10, 4.6))
    for ax, title, counts in [(axes[0], 'Bài báo: biểu quyết (Bảng 2, tr. 12)', [[167, 7], [8, 4]]), (axes[1], 'DT032: phân loại (3 lần chạy)', [[12, 0], [0, 12]])]:
        ax.imshow(counts, cmap='Blues', vmin=0, vmax=max(max(row) for row in counts))
        for i in range(2):
            for j in range(2):
                ax.text(j, i, str(counts[i][j]), ha='center', va='center', fontsize=18, color='white' if counts[i][j] > max(max(row) for row in counts)/2 else 'black')
        ax.set_title(title, fontsize=11)
    axes[0].set(xticks=[0, 1], xticklabels=['CA ủng hộ', 'CA phản đối'], yticks=[0, 1], yticklabels=['Browser ủng hộ', 'Browser phản đối'])
    axes[1].set(xticks=[0, 1], xticklabels=['Báo vi phạm', 'Báo đạt'], yticks=[0, 1], yticklabels=['Thực tế vi phạm', 'Thực tế đạt'])
    fig.tight_layout()
    save(fig, '04_ma_tran_doi_chieu.png')

    rows = '\n'.join(f"| {i} | {r['total_duration_sec']:.4f} | 4 | 4 | 0 | 0 | 100% | 0% |" for i, r in enumerate(runs, 1))
    report = f'''# Đối chiếu bài báo WebPKI và kết quả thực nghiệm DT032

Ngày lập: 03/11/2026. Phân tích các kết quả đã lưu, không chạy lại thí nghiệm.

## 1. Phạm vi so sánh

**Kết quả của bạn phù hợp với hướng tăng cường bảo mật Web, nhưng không phải phép tái lập định lượng của bài báo.** Bài báo của Karl Grindal, Milton Mueller và Vagisha Srivastava (2025), *Non-governmental governance of trust on the internet: WebPKI as public good*, Journal of Cybersecurity 11(1), tyaf018, nghiên cứu quản trị WebPKI. DT032 kiểm tra bốn chính sách HTTPS trên ứng dụng lab. Vì khác đối tượng, đơn vị đo và dữ liệu, không thể kết luận DT032 tốt hơn tác giả từ các tỷ lệ phần trăm.

Nguồn gốc: [PDF bài báo](../../01_Tai_lieu_nghien_cuu/Paper_DT032.pdf), [DOI](https://doi.org/10.1093/cybsec/tyaf018). Hình gốc bên dưới được kết xuất trực tiếp từ PDF, ghi nguồn Grindal và cộng sự (2025); bài báo công bố theo CC BY-NC 4.0. Hình 1 có ghi nhận nguồn và giấy phép riêng trong bản gốc. Các hình DT032 được vẽ mới từ JSON.

## 2. Các hình của tác giả và khả năng đối chiếu

| Hình gốc | Trang | Nội dung | Khả năng đối chiếu với DT032 |
|---|---:|---|---|
| 1 | 4 | Chuỗi chứng chỉ WebPKI | Đối chiếu kiến trúc; lab chưa đo niềm tin của public root store |
| 2 | 6 | Thị phần chứng chỉ của CA, biểu đồ tròn | Mượn cách trình bày cơ cấu; DT032 không có dữ liệu thị phần CA |
| 3–4 | 6–7 | Thị phần trình duyệt desktop/mobile | Không có mẫu sử dụng trình duyệt tương ứng |
| 5 | 7 | Số CA trong root store, biểu đồ cột | Mượn dạng cột để so sánh hai chế độ; khác đại lượng |
| 6–8 | 9 | Phân bố vùng và tham gia CA/B Forum | Không có dữ liệu địa lý/tổ chức tương ứng |
| 9 | 10 | Hoạt động tổ chức theo thời gian | Ba lần chạy lab chỉ phản ánh độ lặp lại |
| 10 | 12 | Tăng trưởng chứng chỉ và miền Let’s Encrypt | Không có chuỗi dữ liệu phát hành chứng chỉ |
| 11 | 13 | Giao nhau giữa các trust store | Hai chế độ lab không phải các tập CA tin cậy |
| 12 | 13 | Số chứng chỉ gốc theo thời gian | Mượn dạng đường cho runtime, không so giá trị trên cùng trục |

Các trang hình gốc: [tr. 4](assets/paper_page_04.png), [tr. 6](assets/paper_page_06.png), [tr. 7](assets/paper_page_07.png), [tr. 9](assets/paper_page_09.png), [tr. 10](assets/paper_page_10.png), [tr. 12](assets/paper_page_12.png), [tr. 13](assets/paper_page_13.png).

## 3. Dữ liệu thực nghiệm được chọn

Nguồn chính: [summary.json](../../06_Ket_qua_thuc_nghiem/security_audit/summary.json), cùng [lần 1](../../06_Ket_qua_thuc_nghiem/security_audit/run_01.json), [lần 2](../../06_Ket_qua_thuc_nghiem/security_audit/run_02.json), [lần 3](../../06_Ket_qua_thuc_nghiem/security_audit/run_03.json). Bộ này trùng nội dung summary của `Minh_chung_Gate/audit_PASS_final`. Không cộng hai bản sao thành hai thí nghiệm.

Timestamp summary: 2026-10-19 19:54:28 UTC, tương ứng 20/10/2026 02:54:28 tại UTC+7. Môi trường ghi trong summary: Windows 11, Python 3.14.3. Chính sách: HSTS max-age ≥ 31.536.000 giây và TLS 1.3-only.

| Lần | Runtime (s) | TP | TN | FP | FN | Recall | FPR |
|---:|---:|---:|---:|---:|---:|---:|---:|
{rows}

Trung bình **{mean:.4f} s**, độ lệch chuẩn mẫu **{sd:.4f} s** (n−1, n=3), hệ số biến thiên **{sd/mean*100:.3f}%**. Mỗi lần gồm 8 trường hợp: 4 vi phạm gieo ở vulnerable và 4 cấu hình đạt ở hardened. Tổng 24 lượt là lặp lại cùng 8 trường hợp, không phải 24 trường hợp độc lập.

## 4. Biểu đồ tròn theo cách trình bày Hình 2–4

### Bản gốc: thị phần CA và trình duyệt, trang 6

![Hình 2 và 3 gốc trong bài báo](assets/paper_page_06.png)

### Kết quả của bạn: cơ cấu phân loại

![Cơ cấu TP và TN của DT032](assets/01_co_cau_ket_qua.png)

TP=12 và TN=12 chiếm mỗi nhóm 50% số lượt; FP=FN=0 được ghi ngoài biểu đồ vì lát có giá trị 0 không hiển thị. Đây là cơ cấu kết quả phân loại, không phải thị phần. Không so 50% TP với 62% thị phần Let’s Encrypt ở Hình 2.

## 5. Biểu đồ cột theo cách trình bày Hình 5

### Bản gốc: số CA trong các root store, trang 7

![Hình 4 và 5 gốc trong bài báo](assets/paper_page_07.png)

### Kết quả của bạn: vi phạm theo chính sách và chế độ

![Vi phạm theo chính sách qua 3 lần chạy](assets/02_vi_pham_theo_chinh_sach.png)

Mỗi chính sách bị vi phạm ở vulnerable trong 3/3 lần và không có phát hiện vi phạm ở hardened trong 3/3 lần. Tổng số vi phạm mỗi lần giảm từ 4 xuống 0 (giảm 100% trong phạm vi lab).

| Chính sách | Vulnerable, quan sát lần 1 | Hardened, quan sát lần 1 |
|---|---|---|
| HTTP → HTTPS | HTTP 200, không có Location | HTTP 308, Location đúng URL HTTPS dự kiến |
| HSTS | Không có header | `max-age=31536000` |
| Script trên HTTPS | `http://localhost:5080/insecure.js` | `/secure.js`, không có nguồn script HTTP |
| TLS 1.3-only | Chấp nhận TLS 1.2; từ chối TLS 1.3 | Từ chối TLS 1.2; chấp nhận TLS 1.3 |

TLS 1.2 được tính là vi phạm **chính sách riêng của lab**, không có nghĩa mọi cấu hình TLS 1.2 đều không an toàn. Detector kiểm tra nguồn script trong HTML; kết quả này không tự chứng minh trình duyệt chặn mọi mixed content.

## 6. Biểu đồ đường theo cách trình bày Hình 10 và 12

### Bản gốc: giao nhau trust store và số root certificate, trang 13

![Hình 11 và 12 gốc trong bài báo](assets/paper_page_13.png)

### Kết quả của bạn: runtime qua các lần lặp

![Runtime của detector DT032](assets/03_thoi_gian.png)

Chênh lệch lớn nhất–nhỏ nhất là {max(durations)-min(durations):.4f} giây. Thời gian tương đối ổn định trong ba lần đo này. Trục X là lần chạy lặp, không phải chuỗi nhiều năm như bài báo; không suy ra xu hướng hiệu năng dài hạn. Runtime detector cũng không phải thời gian toàn bộ pipeline CI.

## 7. Đối chiếu dạng ma trận với Bảng 2 của tác giả

![Hai ma trận với ý nghĩa và thang màu riêng](assets/04_ma_tran_doi_chieu.png)

Ma trận trái được vẽ lại từ **Bảng 2, trang 12**: 167 phiếu được cả hai nhóm ủng hộ, 7 được browser ủng hộ nhưng CA phản đối, 8 theo chiều ngược lại và 4 bị cả hai phản đối; tổng 186 phiếu đủ quorum. Ma trận phải là TP=12, FN=0, FP=0, TN=12 của DT032. **Bảng 2 không phải confusion matrix**; hai ô chéo của bài báo không phải FP/FN. Mỗi ma trận dùng thang màu riêng; không so độ đậm giữa hai hình.

## 8. So sánh kết quả và kết luận có thể rút ra

| Khía cạnh | Tác giả | Kết quả của bạn | Diễn giải |
|---|---|---|---|
| Cấp độ đánh giá | Hệ sinh thái CA, browser và thể chế | Ứng dụng HTTPS local, hai chế độ | Bổ sung ở cấp triển khai |
| Tăng cường bảo mật | Tr. 12: Google từ 48% lưu lượng mã hóa (2013) lên 95% (2023); Firefox từ 27% trang HTTPS (2013) lên 79% (2023) | Tỷ lệ đạt chính sách từ 0/4 lên 4/4 mỗi lần | Cùng hướng cải thiện, khác mẫu số và chỉ số |
| Giảm sai sót | Tr. 13 dẫn nghiên cứu khác: hơn 12% chứng chỉ lỗi/mis-issued năm 2012; 0,02% vi phạm tiêu chuẩn năm 2017 | Vi phạm gieo trong lab từ 4 xuống 0 | Không so trực tiếp tỷ lệ lỗi chứng chỉ với lỗi cấu hình website |
| Khả năng phát hiện | Không báo recall/precision của detector DT032 | Recall=100%, precision=100%, FPR=0%, accuracy=100% | Chỉ xác nhận trên bộ trường hợp đã thiết kế |
| Độ lặp lại và runtime | Không có benchmark detector tương ứng | {mean:.4f} ± {sd:.4f} s, 3 lần | Không có số liệu tác giả để tính mức tăng tốc |

Công thức: recall=TP/(TP+FN); precision=TP/(TP+FP); FPR=FP/(FP+TN); accuracy=(TP+TN)/(TP+TN+FP+FN). Coverage=8/8=100% chỉ nói tới ma trận chính sách đã định nghĩa, không phải bao phủ toàn bộ rủi ro HTTPS/WebPKI.

**Kết luận dùng trong báo cáo:** “Thực nghiệm DT032 cho thấy bộ kiểm tra phát hiện đủ bốn vi phạm được gieo và xác nhận cấu hình hardened đạt bốn chính sách trong cả ba lần chạy. Kết quả minh họa việc thực thi chính sách bảo mật tại cấp ứng dụng, bổ sung cho phân tích quản trị WebPKI của Grindal và cộng sự (2025). Do khác dữ liệu và thước đo, nghiên cứu này không tái lập các kết quả thị phần, root store hay hoạt động CA/B Forum, và không chứng minh vượt trội so với bài báo.”

## 9. Bằng chứng bổ sung và giới hạn

- [Pytest JSON](../../06_Ket_qua_thuc_nghiem/pytest_results.json): 6/6 test passed, tổng thời gian 13,6799 s. Đây là lượt kiểm thử khác; không gộp runtime này vào ba lần audit. Test passed nghĩa là hành vi khớp kỳ vọng kiểm thử, kể cả kỳ vọng phát hiện cấu hình vulnerable.
- [Gate FAIL backup](../Minh_chung_Gate/audit_FAIL_backup/summary.json): summary ghi 1 lần, TP=4, TN=3, FP=1, FN=0, precision=80%, FPR=25%. Đây là mốc kiểm tra Gate riêng; không trộn vào tập kết quả cuối và không lấy các file run dư trong thư mục làm lần lặp của summary đó.
- [Gate PASS final](../Minh_chung_Gate/audit_PASS_final/summary.json): bản sao kết quả cuối, không phải mẫu độc lập bổ sung.
- Bộ kiểm tra được xây dựng trên chính lab và ground truth gieo lỗi; chưa có tập website độc lập để ước lượng khả năng tổng quát. Chứng chỉ local không đại diện niềm tin public WebPKI. Ba lần đo chưa đủ mô tả phân bố hiệu năng rộng.
- Các báo cáo ZAP có sẵn chưa được gán nhãn và ghép tương đương từng phát hiện trong báo cáo này; không dùng số cảnh báo ZAP để thay TP/FP hoặc số liệu tác giả.

## 10. Phần mở rộng WebPKI

Đã bổ sung bộ kiểm tra chứng chỉ và chuỗi tin cậy riêng: [hướng dẫn và phạm vi](../../docs/08_WebPKI_extension.md), [kết quả thực nghiệm mở rộng](../../06_Ket_qua_thuc_nghiem/webpki_extension/Bao_cao_mo_rong.md). Phần mở rộng không thay đổi các số liệu HTTPS ban đầu trong báo cáo này. Kết quả chi tiết và thời điểm chạy nằm trong báo cáo mở rộng.

## 11. Tái tạo biểu đồ

Từ thư mục gốc dự án, chạy `python tools/make_paper_comparison.py` (cần matplotlib và numpy). Lệnh kiểm tra JSON chi tiết với summary, tính lại trung bình/độ lệch chuẩn và sinh lại bốn hình cùng Markdown. Các ảnh trang bài báo là bản kết xuất từ PDF gốc đi kèm thư mục `assets`; giữ thư mục này cùng file Markdown khi chia sẻ.
'''
    (OUT / 'So_sanh_ket_qua_voi_bai_bao.md').write_text(report, encoding='utf-8')
    print(OUT / 'So_sanh_ket_qua_voi_bai_bao.md')


if __name__ == '__main__':
    main()
