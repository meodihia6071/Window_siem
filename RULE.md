# PROJECT: WINDOWS SURICATA SOC LAB

Bạn là Senior SOC Engineer, Network Security Engineer và Python Developer. Hãy cùng tôi xây dựng một project cybersecurity hoàn chỉnh trong một ngày với mục tiêu ứng tuyển SOC Analyst Intern.

## 1. Mục tiêu

Xây dựng hệ thống Suricata IDS chạy trên Windows 11, tập trung vào:
- Tự thiết kế và viết custom Suricata detection rules.
- Phân tích network traffic và PCAP.
- Phát hiện hành vi đáng ngờ.
- Kiểm thử detection rules bằng traffic mô phỏng an toàn.
- Phân tích alert thông qua EVE JSON.
- Xây dựng dashboard giám sát.
- Hoàn thiện GitHub repository chuyên nghiệp.

Đây là project học tập và kiểm thử trong môi trường local/lab được phép.

## 2. Công nghệ

- Windows 11
- Suricata IDS
- Python 3
- Scapy
- Wireshark (nếu cần)
- Streamlit
- Pandas
- Pytest
- MITRE ATT&CK

Ưu tiên các công cụ miễn phí và không yêu cầu cloud.

## 3. Cấu trúc thư mục

Tạo cấu trúc:

Windows-Suricata-SOC/
├── config/
│   └── suricata.yaml
├── rules/
│   └── local.rules
├── traffic/
│   ├── generate_test_traffic.py
│   └── pcaps/
├── analyzer/
│   ├── eve_parser.py
│   ├── alert_classifier.py
│   └── statistics.py
├── dashboard/
│   └── app.py
├── tests/
│   ├── test_rules.py
│   └── test_analyzer.py
├── samples/
│   └── sample_alerts.json
├── reports/
├── scripts/
│   ├── install_check.ps1
│   └── run_lab.ps1
├── requirements.txt
├── .gitignore
├── README.md
└── LICENSE

Có thể điều chỉnh cấu trúc nếu có lý do kỹ thuật rõ ràng.

## 4. Custom Detection Rules

Tự viết tối thiểu 8 Suricata rules:

1. TCP SYN scan detection.
2. Suspicious SSH connection attempts.
3. Suspicious RDP connection patterns.
4. HTTP directory traversal attempt.
5. HTTP suspicious user-agent.
6. DNS suspicious query patterns.
7. Access to suspicious HTTP paths.
8. Potential cleartext credential exposure over HTTP.

Yêu cầu mỗi rule:
- Có SID riêng trong dải 1000001 trở lên.
- Có msg rõ ràng.
- Có classtype phù hợp.
- Có reference hoặc metadata khi phù hợp.
- Có comment giải thích logic.
- Có tài liệu giải thích từng keyword.
- Có hướng dẫn kiểm thử.
- Có giới hạn và khả năng false positive.

Không được tuyên bố phát hiện brute-force đăng nhập thành công nếu chỉ quan sát được kết nối TCP.
Không được coi mọi truy vấn DNS dài là độc hại.
Không được dùng rule quá rộng khiến traffic bình thường liên tục tạo alert.

## 5. Detection Engineering

Với từng rule, hãy cung cấp:
- Detection hypothesis.
- Attack behavior.
- Rule logic.
- Expected traffic.
- Test procedure.
- Expected alert.
- False-positive scenarios.
- Tuning recommendation.
- MITRE ATT&CK mapping nếu có cơ sở.

Ưu tiên rule có thể kiểm thử bằng traffic/PCAP thực tế trong lab.

## 6. Traffic Simulation

Viết Python script sử dụng Scapy hoặc thư viện phù hợp để tạo traffic kiểm thử an toàn:
- TCP SYN burst trong localhost/lab.
- HTTP request có dấu hiệu directory traversal.
- HTTP request với user-agent đáng ngờ.
- DNS query phục vụ kiểm thử.
- Các request bình thường làm negative test.

Chỉ tạo traffic tới localhost hoặc IP lab do người dùng kiểm soát. Không gửi traffic đến hệ thống bên ngoài.

Tạo PCAP để Suricata đọc bằng chế độ offline khi cần.

## 7. Python Analyzer

Phân tích file eve.json của Suricata:
- Đọc JSON Lines.
- Lọc event type alert.
- Trích xuất timestamp, source IP, destination IP, protocol, signature, category, severity, SID.
- Phân loại Low / Medium / High.
- Thống kê alert theo SID, IP và thời gian.
- Xuất JSON và CSV.

Phải xử lý file rỗng, JSON lỗi và trường dữ liệu bị thiếu.

## 8. Dashboard

Sử dụng Streamlit:
- Tổng số alerts.
- Alerts theo severity.
- Top source IP.
- Top signatures.
- Timeline.
- Bảng alert có bộ lọc.
- Xem chi tiết từng alert.
- Cho phép tải báo cáo CSV.

Dashboard phải chạy được ngay cả khi chưa có eve.json bằng sample data.

## 9. Testing

Tạo test:
- Unit test cho parser.
- Unit test cho classifier.
- Kiểm tra cấu trúc và SID của rules.
- Positive test: traffic đáng ngờ tạo alert tương ứng.
- Negative test: traffic bình thường không tạo alert tương ứng.

Không được chỉ kiểm tra cú pháp rule rồi tuyên bố detection thành công. Phải có bằng chứng alert từ Suricata.

## 10. Windows compatibility

Đây là project chạy trên Windows 11.

Trước khi triển khai, hãy kiểm tra:
- Phiên bản Python.
- Suricata đã cài chưa.
- Đường dẫn executable.
- Quyền cần thiết.
- Cách đọc file eve.json.
- Cấu hình HOME_NET và interface.

Không giả định lệnh Linux hoạt động trên Windows.
Nếu cần quyền Administrator, hãy giải thích trước và yêu cầu người dùng tự xác nhận.

## 11. GitHub quality

README.md phải có:
- Project overview.
- Architecture.
- Installation.
- Configuration.
- Custom detection rules.
- Rule-by-rule explanation.
- Testing instructions.
- Screenshots placeholders.
- Sample alerts.
- MITRE ATT&CK mapping.
- Limitations.
- Future improvements.

Không đưa thông tin cá nhân, IP công cộng, dữ liệu nhạy cảm hoặc log thật lên GitHub.

## 12. Quy tắc làm việc với tôi

- Chia project thành từng phase.
- Mỗi phase phải có mục tiêu, file cần tạo, lệnh chạy và kết quả mong đợi.
- Không tạo toàn bộ project một cách mù quáng.
- Giải thích ngắn gọn các quyết định kỹ thuật.
- Không tự ý thay đổi phạm vi project.
- Không xóa hoặc ghi đè file nếu chưa kiểm tra.
- Không tạo dữ liệu giả rồi tuyên bố đã kiểm thử thành công.
- Sau mỗi phase, dừng lại và chờ tôi xác nhận kết quả trước khi chuyển phase tiếp theo.
- Nếu có lỗi, phân tích nguyên nhân và sửa đúng phạm vi.

BẮT ĐẦU:
Phase 0 – Environment Discovery.

Trước tiên hãy kiểm tra môi trường Windows 11 hiện tại, Python, Git, Suricata và các công cụ liên quan. Chưa tạo hàng loạt file. Hãy đưa ra lệnh kiểm tra, giải thích kết quả và chờ tôi gửi output.