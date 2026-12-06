# Hướng dẫn chạy Windows Suricata SOC Lab

Các lệnh dưới đây chạy trên Windows PowerShell. Thư mục project là:

```powershell
cd C:\Users\hakho\Downloads\Windows-SIEM\Window_siem
```

## Chạy nhanh bằng một lần bấm

Nhấp đúp `START_LAB.bat` ở thư mục project. Launcher sẽ:

1. Kiểm tra Python virtual environment, Suricata và Npcap.
2. Tự chọn adapter Ethernet/Wi-Fi private đang có default route; nếu không có, dùng VirtualBox Host-only `192.168.56.1` khi địa chỉ này tồn tại.
3. Mở dashboard trong cửa sổ Command Prompt riêng dưới quyền user thường và đợi server sẵn sàng.
4. Yêu cầu xác nhận UAC để mở Suricata trong cửa sổ Administrator riêng.

Chấp nhận UAC để bắt đầu capture. Launcher sẽ tự mở browser tới `http://127.0.0.1:8501`; nếu browser không bật, nhập URL đó thủ công. Dừng sensor trong cửa sổ Administrator bằng **Ctrl+C**; dừng dashboard trong cửa sổ Command Prompt bằng **Ctrl+C**. Nếu hủy UAC, dashboard vẫn có thể chạy nhưng sensor không khởi động. Địa chỉ adapter được đọc tại thời điểm chạy; launcher chỉ chọn private IPv4, không tự chọn IP public.

Nếu launcher không tìm thấy adapter, dùng các bước thủ công bên dưới. Launcher là file `.bat` tiện chạy trong project; project vẫn cần các file cấu hình, venv, Suricata và Npcap đã cài.

## Chạy sensor để bắt traffic Windows

Suricata chạy trong một cửa sổ PowerShell riêng và cần mở PowerShell bằng **Run as Administrator**.

1. Kiểm tra IP và subnet hiện tại của các adapter:

   ```powershell
   Get-NetIPAddress -AddressFamily IPv4 |
     Format-Table InterfaceAlias, IPAddress, PrefixLength, AddressState
   ```

2. Chọn adapter cần giám sát:

   - **VirtualBox Host-only mặc định:**

     ```powershell
     .\scripts\run_windows_sensor.ps1
     ```

     Script mặc định dùng interface `192.168.56.1` và HOME_NET `192.168.56.0/24`.

   - **Ethernet/Wi-Fi Windows:** thay IP và subnet bằng giá trị hiện tại vừa kiểm tra:

     ```powershell
     .\scripts\run_windows_sensor.ps1 -Interface <IPv4-của-adapter> -HomeNet <subnet/CIDR>
     ```

     Ví dụ định dạng: `-Interface 192.168.1.25 -HomeNet 192.168.1.0/24`. Ví dụ này chỉ minh họa cú pháp; địa chỉ adapter có thể thay đổi.

Sensor ghi EVE JSON vào `logs\eve.json`. Để dừng capture, nhấn **Ctrl+C** trong cửa sổ sensor. Suricata chỉ giám sát adapter đã chọn; capture adapter không đồng nghĩa với thu Windows Event Logs hoặc nhìn thấy mọi thiết bị trên LAN.

## Chạy dashboard

Mở cửa sổ PowerShell thứ hai, không cần Administrator:

```powershell
cd C:\Users\hakho\Downloads\Windows-SIEM\Window_siem
.\.venv\Scripts\python.exe -m streamlit run dashboard\app.py --server.address 127.0.0.1
```

Mở URL Streamlit được in trong terminal, thường là `http://127.0.0.1:8501`.

- Chọn **Auto** để đọc alert và network activity (`dns`, `http`, `tls`, `quic`, `flow`) từ `logs\eve.json`. Auto mặc định ghép thêm ví dụ giả để giao diện không trống; tắt **Include labeled MOCK examples** nếu muốn chỉ xem EVE thật.
- Chọn **Local EVE file** để nạp một file EVE khác, ví dụ `logs\phase4-final-positive\eve.json`.
- **Live refresh** bật sẵn: dashboard đọc lại file và cập nhật metrics, charts, và bảng mỗi 2 giây. Có thể đổi chu kỳ thành 1, 2, 5, 10, hoặc 30 giây, hoặc tắt tự refresh bằng công tắc.
- Dashboard chỉ đọc file EVE; Suricata sensor phải đang chạy để có dòng mới. Nếu thời gian `Last read` thay đổi nhưng log không đổi, kiểm tra cửa sổ Administrator của Suricata và đảm bảo đã chấp nhận UAC trong launcher.
- Bảng **Hoạt động mạng gần đây** giải thích từng dòng: DNS là truy vấn tên miền, TLS/QUIC thường chỉ cho thấy tên host/metadata, còn HTTP không mã hóa có thể cho thấy host và đường dẫn.
- Dòng **MOCK · DEMO GIẢ** là dữ liệu minh họa, không phải traffic thật hay bằng chứng detection. Tắt ví dụ giả bằng checkbox hoặc chọn **Local EVE file** để xem riêng dữ liệu thật.
- Nếu EVE thật không có alert, dashboard vẫn có thể hiện network activity nhưng hiển thị riêng rằng chưa có security alert.
- Chọn **Synthetic demo** khi chỉ muốn xem thử dashboard. Alert demo được gắn nhãn synthetic và không phải bằng chứng Suricata.

Đóng dashboard bằng **Ctrl+C** trong cửa sổ Streamlit.

## Tạo PCAP kiểm thử offline (không gửi traffic lên mạng)

Mở PowerShell tại project root. Script chỉ ghi PCAP ra đĩa; không phát packet qua adapter:

```powershell
.\.venv\Scripts\python.exe traffic\generate_test_traffic.py --scenario positive --output traffic\pcaps\positive.pcap --force
```

Trong PowerShell **Run as Administrator**, xử lý PCAP bằng Suricata:

```powershell
cd C:\Users\hakho\Downloads\Windows-SIEM\Window_siem
New-Item -ItemType Directory -Force logs\manual-offline | Out-Null
$env:Path = 'C:\Windows\System32\Npcap;' + $env:Path
& 'C:\Program Files\Suricata\suricata.exe' `
  -c config\suricata.yaml `
  -r traffic\pcaps\positive.pcap `
  -l logs\manual-offline `
  --set 'vars.address-groups.HOME_NET=[198.51.100.0/24]' `
  -v
```

EVE output của lần chạy này nằm tại `logs\manual-offline\eve.json`. Trong dashboard chọn **Local EVE file** và nạp file đó. Địa chỉ `198.51.100.0/24` chỉ dùng cho PCAP mô phỏng; không dùng làm địa chỉ mạng thật của Windows.

## Kiểm tra kết quả

Các bước cấu hình và giới hạn capture nằm trong [README](README.md). Chi tiết logic rule nằm trong [detection-rules.md](docs/detection-rules.md), còn số liệu kiểm thử đã xác thực nằm trong [báo cáo detection validation](reports/detection-validation.md).

Chạy unit tests:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```
