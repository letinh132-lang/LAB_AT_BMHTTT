LAB 5: HÀM BĂM – CHỨNG CHỈ SỐ – BCRYPT

Họ và tên: Lê Thanh Tịnh
MSSV: 1150080160
An toàn và Bảo mật thông tin


HÀM BĂM – CHỨNG CHỈ SỐ – BCRYPT TRAO ĐỔI KHÓA DIFFIE–
HÀM BĂM – CHỨNG CHỈ SỐ – BCRYPT
MD5 – SHA-1/256/512 – Toàn vẹn tệp – X.509 (SHA256withRSA) – BCrypt – SQL Server

Quản lý thư viện: Apache Maven
mssql-jdbc (12.8.1.jre11): Kết nối Microsoft SQL Server.
bcprov-jdk18on \& bcpkix-jdk18on (1.78.1): Thư viện Bouncy Castle tạo và ký chứng chỉ số X.509.
jbcrypt (0.4): Thư viện băm mật khẩu an toàn BCrypt.
HashUtil.java: Cung cấp hàm băm chuỗi UTF-8 và băm tệp tin theo khối đệm 8 KB (MessageDigest), xuất chuỗi HEX chữ thường.
FileTextIO.java: Hỗ trợ mở và lưu tệp văn bản .txt (UTF-8) qua JFileChooser.
DbConfig.java \& HistoryDao.java: Quản lý kết nối JDBC động trong bộ nhớ và ghi/truy vấn lịch sử thao tác vào 3 bảng dbo.HashHistory, dbo.PasswordUsers, dbo.CertificateHistory.

