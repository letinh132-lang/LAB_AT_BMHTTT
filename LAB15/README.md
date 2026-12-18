# LAB 6: An toàn mạng và giám sát hệ thống

- Sinh viên: Lê Thanh Tịnh
- MSSV: 1150080160
- Môi trường: Windows 10, Python 3.11.9 (.venv), VS Code, Npcap
- Link https://youtu.be/REX2oa1GARk
## Chuẩn bị

Tạo môi trường ảo .venv và cài scapy 2.8.0, requests 2.34.2, psutil 7.2.2, python-telegram-bot 22.8. Npcap chạy bình thường, thấy được Loopback Pseudo-Interface 1.

## Bài 01: Web Server

Chạy server HTTP tại 127.0.0.1:8080. Làm 3 mức: trả văn bản (200), chia đường dẫn trả 200 hoặc 404, và trả giao diện index.html, admin.html. Đã sửa lỗi IndentationError do thụt lề.

## Bài 02: IP và MAC của Gateway

Mạng Wi-Fi, IP máy 192.168.101.166, gateway 192.168.101.1. Gửi ARP Request lấy MAC của gateway, kết quả khớp với lệnh arp -a.

## Bài 03: Bắt gói TCP trên Loopback

Bắt gói ở cổng 8080, thấy đủ bắt tay 3 bước (S, SA, A), truyền dữ liệu (PA) và đóng kết nối (FA).

## Bài 04: Kiểm tra cổng

Quét cổng 80, 443, 8080 trên 127.0.0.1. Cổng 8080 là OPEN khi server chạy, sau khi tắt server thì thành CLOSED (refused).

## Bài 05: Ping và ICMP

Bắt các gói Echo Request (Type 8) và Echo Reply (Type 0), lưu vào icmp_original.pcap. Trên bản sao, đổi payload thành LAB6_MODIFIED (13 byte), tính lại độ dài IP (41 byte) và checksum IP, ICMP, lưu vào icmp_modified.pcap.

## Bài 06: Giám sát hệ thống

Lấy 3 mẫu thông số (CPU, Memory, OS, Python, Disk, Network, 5 tiến trình đầu) ghi vào system_monitor.log. Đã thử tạo và gửi bản tin giám sát định kỳ.

## Mở rộng

Làm giao diện Tkinter "Lab 6 - Port Scanner" để kiểm tra 3 cổng cục bộ, và thêm thông tin Disk vào bản tin giám sát.
