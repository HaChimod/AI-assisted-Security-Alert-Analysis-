Để triển khai hệ thống SOAR trong môi trường thử nghiệm, thực hiện theo các bước thiết lập dưới đây trên máy chủ Wazuh Manager:

Bước 1: Tải mã nguồn dự án về máy chủ
Sử dụng Git để sao chép kho lưu trữ mã nguồn trực tiếp từ link dự án và di chuyển vào thư mục làm việc:

Bash
git clone https://github.com/HaChimod/AI-assisted-Security-Alert-Analysis-
cd AI-assisted-Security-Alert-Analysis-
Bước 2: Cài đặt các thư viện phụ thuộc
Hệ thống yêu cầu thư viện mã nguồn mở của OpenAI để tương tác với hạ tầng Groq API. Tiến hành cài đặt qua trình quản lý gói pip:

Bash
pip install openai
Bước 3: Cấu hình biến môi trường cho hệ thống
Mã nguồn sử dụng biến môi trường hệ điều hành nhằm tối ưu tính bảo mật và quản lý API Key linh hoạt. Điền khóa cấu hình Groq API của bạn bằng lệnh sau:

Bash
export GROQ_API_KEY="dien_api_key_groq_cua_ban_tai_day"
Bước 4: Khởi chạy tệp tin wazuh.py
Tiến hành chạy tệp tin cấu hình chính wazuh.py bằng quyền quản trị cao nhất (root privileges). Việc sử dụng tham số -E là bắt buộc để hệ thống giữ lại biến môi trường GROQ_API_KEY vừa cấu hình ở Bước 3, phục vụ cho việc thực thi các lệnh tương tác tường lửa, gọi lệnh agent_control nhằm cô lập IP độc hại:

Bash
sudo -E python3 wazuh.py
