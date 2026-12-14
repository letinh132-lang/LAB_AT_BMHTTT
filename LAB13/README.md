LAB 4: TRAO ĐỔI KHÓA DIFFIE-HELLMAN VÀ TCP SOCKET
Họ và tên: Lê Thanh Tịnh
MSSV: 1150080160
An toàn và Bảo mật thông tin


LAB 4
TRAO ĐỔI KHÓA DIFFIE–HELLMAN VÀ TCP SOCKET
Alice – Bob – DESCS – Socket CLI – Socket Swing – SQL Server
Cấu trúc mã nguồn 
CryptoUtil.java: Sinh cặp khóa Diffie-Hellman 2048-bit, tính bí mật chung (KeyAgreement), tạo dấu vân tay SHA-256 (16 ký tự HEX), dẫn xuất khóa DES 8-byte / AES 16-byte và mã hóa/giải mã DES/CBC/PKCS5Padding, AES/GCM/NoPadding.
frm\_Menu.java: Cửa sổ điều hướng trung tâm cho phép mở đồng thời các form chức năng.
frm\_DESCS.java: Mã hóa và giải mã thông điệp bằng thuật toán DES-CBC sử dụng khóa chung vừa thỏa thuận.
SocketProtocol.java, ServerWorker.java, frm\_socket\_Server.java, frm\_socket\_Client.java: Thiết lập kênh truyền TCP (cổng 12345), bắt tay Diffie-Hellman tự động và truyền nhận bản tin mã hóa AES/GCM/NoPadding đa luồng.


