# Báo cáo Phân tích & Thiết kế Hệ thống

Dự án: VulnerScanner – Trình quét lỗ hổng mạng cục bộ
Ngày cập nhật: 2025-11-12
Phiên bản: 1.0

---

## 1. Mục tiêu hệ thống
- Tự động phát hiện host đang hoạt động trong mạng LAN/WAN mục tiêu.
- Quét cổng, xác định dịch vụ và phiên bản (banner grabbing/service detection).
- Tra cứu lỗ hổng CVE từ NVD, tính toán mức rủi ro theo CVSS v3.1.
- Xuất báo cáo dạng văn bản (TXT) dễ đọc, kèm thống kê tổng quan.
- Có thể chạy trên Windows (không yêu cầu quyền admin với TCP Connect).

## 2. Phạm vi
- Hỗ trợ mục tiêu: IP đơn, CIDR (ví dụ 192.168.1.0/24), hostname.
- Phân tích ở lớp mạng: host discovery (ICMP/ARP/TCP), port scan (Scapy), banner/service detection.
- Nguồn dữ liệu CVE: NVD (NIST) – Không dùng dịch vụ bên thứ ba khác.
- Báo cáo: TXT-only (giảm độ phức tạp, tối ưu độ tin cậy).

## 3. Yêu cầu
### 3.1. Chức năng
- Khởi chạy qua CLI: chọn target, cổng, phương thức discovery, nơi xuất báo cáo.
- Phát hiện host sống: ICMP, ARP (cùng subnet), TCP connect một số cổng.
- Quét cổng mở: hỗ trợ "common" cổng, danh sách tùy chỉnh, hoặc full.
- Nhận diện dịch vụ & phiên bản: banner grabbing trên các cổng mở.
- Tra cứu NVD: tìm CVE liên quan theo từ khóa sản phẩm/phiên bản.
- Tính rủi ro: tổng hợp theo CVSS v3.1, phân loại None/Low/Medium/High/Critical.
- Lưu trữ tùy chọn vào CSDL (SQLite) để truy xuất lịch sử.
- Xuất báo cáo TXT: tổng quan, chi tiết theo host/dịch vụ/CVE.

### 3.2. Phi chức năng
- Hiệu năng: dùng đa luồng cho discovery/scan; tối ưu số lần gọi NVD (tôn trọng rate limit).
- Khả dụng: chạy được trên Windows mà không cần quyền admin (TCP Connect); SYN scan yêu cầu admin.
- Tính mở rộng: module hóa theo thành phần (discovery, scanner, detector, mapper, risk, reporter, orchestrator, storage).
- Ghi log: Loguru + Rich, dễ theo dõi, tách log file.

## 4. Kiến trúc tổng thể
- Mô hình tầng/module:
  - Discovery: HostDiscovery (ICMP/ARP/TCP) → danh sách host alive.
  - Scanner: PortScanner (Scapy, connect/syn) → danh sách cổng mở.
  - Service Detection: ServiceDetector → banner, product, version.
  - Mapping: CVEMatcher + NVDClient → danh sách CVE cho từng dịch vụ.
  - Risk: RiskCalculator → điểm rủi ro per service/host.
  - Reporter: ReportGenerator → báo cáo TXT.
  - Orchestrator: ScanOrchestrator → điều phối toàn bộ luồng.
  - Storage: Database layer (SQLAlchemy models) → ScanJob, Host, Port, Vulnerability, HostRisk.

```mermaid
flowchart TD
  A[CLI main.py] --> B[Orchestrator]
  B --> C[Discovery]
  C -->|alive hosts| D[Port Scanner]
  D -->|open ports| E[Service Detector]
  E -->|product/version| F[CVE Matcher (NVD)]
  F -->|vulns| G[Risk Calculator]
  G -->|scores| H[Reporter TXT]
  B --> I[(Database)]
```

## 5. Luồng xử lý (end-to-end)
1. CLI nhận tham số: target, ports, discovery, output, cờ no-db/no-reports.
2. Orchestrator khởi tạo, ghi nhận thời gian bắt đầu (đo duration tổng).
3. Discovery theo method đã chọn:
   - ICMP: ping đa luồng 50 worker.
   - ARP: đa luồng ARP trong cùng subnet (lưu ý: có thể bị client isolation).
   - TCP: thử connect một số cổng thường gặp để xác định alive.
4. Port Scanning: Scapy (TCP Connect mặc định; SYN nếu có quyền admin).
5. Service Detection: banner grabbing → product/version.
6. CVE Mapping: tìm CVE trên NVD theo từ khóa (ví dụ "apache 2.4.58").
7. Risk Assessment: tổng hợp CVSS, chọn mức rủi ro cao nhất của host.
8. Lưu DB (tùy chọn) và xuất report TXT. Thêm metadata.duration_seconds vào báo cáo.

```mermaid
sequenceDiagram
  participant U as User/CLI
  participant O as Orchestrator
  participant D as Discovery
  participant S as PortScanner
  participant SD as ServiceDetector
  participant M as CVEMatcher/NVD
  participant R as RiskCalc
  participant RP as Reporter

  U->>O: run_full_scan(target, ports, discovery)
  O->>D: scan()
  D-->>O: alive_hosts
  O->>S: scan(hosts, ports)
  S-->>O: open_ports
  O->>SD: detect_service(host, port)
  SD-->>O: product/version/banner
  O->>M: find_vulnerabilities(service)
  M-->>O: CVE list
  O->>R: calculate_host_risk(services)
  R-->>O: risk_score/risk_level
  O->>RP: generate_report(scan_data+metadata)
  RP-->>O: path TXT
  O-->>U: results + reports
```

## 6. Thiết kế thành phần
### 6.1 Discovery (src/discovery/scanner.py)
- ICMP: dùng ThreadPoolExecutor, system ping trước, fallback Scapy ICMP.
- ARP: đa luồng cho từng IP; batch ARP có thể bị hạn chế do topology/isolation.
- TCP: thử kết nối các cổng phổ biến để đánh dấu host alive.
- Cấu hình: `DISCOVERY_CONFIG` (timeout, workers,…)

### 6.2 Port Scanner (src/scanner/port_scanner.py)
- Scapy-based; hỗ trợ `scan_type`: 'connect' (mặc định) hoặc 'syn' (yêu cầu quyền admin).
- Kết quả gồm `ports`, `scan_duration`, `target_ip`.

### 6.3 Service Detector (src/scanner/service_detector.py)
- Banner grabbing (HTTP/HTTPS/MySQL/…); parse qua BannerParser/CPEParser.

### 6.4 CVE Mapping (src/mapping)
- `NVDClient`: gọi API NVD 2.0, tôn trọng rate-limit.
- `CVEMatcher`: tìm theo từ khóa sản phẩm/phiên bản; chuẩn hóa dữ liệu CVE.

### 6.5 Risk Assessor (src/risk_assessor/risk_calculator.py)
- Ánh xạ mức rủi ro dựa trên CVSS v3.1; host risk = max(service risks).

### 6.6 Reporter (src/reporter/report_generator.py)
- TXT-only; hỗ trợ 2 format dữ liệu đầu vào:
  - Direct: `services` + `risk_assessment` (test workflow).
  - Legacy: `hosts[]` với `services[].vulnerabilities` (orchestrator).
- Hiển thị `Scan Duration` từ `metadata.duration_seconds`.

### 6.7 Orchestrator (src/orchestrator/scan_orchestrator.py)
- Tham số: `target`, `ports`, `scan_type` (connect/syn), `output_dir`.
- Gọi tuần tự: discovery → scan → detect → map CVE → risk → save DB → report.
- Truyền metadata (thời gian bắt đầu/kết thúc, duration) cho Reporter.

### 6.8 Storage (src/storage)
- SQLAlchemy models: `ScanJob`, `Host`, `Port`, `Vulnerability`, `HostRisk`.
- Lưu mỗi lần scan (job), kèm host/services/vulns và điểm rủi ro.

## 7. Mô hình dữ liệu (khái quát)
- ScanJob(job_id, target, started_at, completed_at, duration_seconds)
- Host(id, job_id, ip, hostname, os_guess, risk_score, risk_level)
- Port(id, host_id, port, protocol, service_name, product, version)
- Vulnerability(id, port_id, cve_id, cvss_score, severity, summary)
- HostRisk(id, host_id, score, level, critical_count, high_count, …)

Quan hệ: ScanJob 1–n Host; Host 1–n Port; Port 1–n Vulnerability.

## 8. Cấu hình & Tham số
- `config/settings.py`: LOGGING, DATABASE, DISCOVERY_CONFIG, SCAN_CONFIG (common ports), NVD API key (nếu có), thư mục reports.
- CLI `main.py`:
  - `--target`: IP/CIDR/hostname
  - `--ports`: `common` / `full` / "80,443,22"
  - `--discovery`: `icmp` (khuyến nghị), `arp`, `tcp`, `all`
  - `--no-db`, `--no-reports`, `--output`
  - `--interactive`

## 9. Thuật toán & Chính sách
- Discovery đa luồng (50 worker mặc định) để giảm thời gian.
- Port scan connect (không cần admin), tốc độ ổn định, tránh rủi ro firewall drop SYN.
- Service detection chỉ trên top-N cổng mở để giới hạn thời gian (cấu hình được).
- NVD search: dùng từ khóa "product version"; dừng ở giới hạn CVE/port (cấu hình).
- Risk score = max(CVSS) per service; host risk = max(service risk).

## 10. Hiệu năng
- Song song hóa discovery và quét cổng theo host.
- Cache tạm theo lượt quét để tránh truy vấn NVD trùng lặp.
- Báo cáo TXT đơn giản, ít chi phí format.
- Thực nghiệm:
  - Localhost: ~1–2s (2 cổng, 2 dịch vụ, 4 CVE)
  - /24 với ICMP: 45s (5 host), ARP (tùy topology): 3–15s nhưng có thể ít host hơn.

## 11. Bảo mật
- Tôn trọng target do người dùng cung cấp; không mở rộng ngoài phạm vi.
- Không thực hiện khai thác (exploit), chỉ liệt kê lỗ hổng đã biết.
- Chú ý bản quyền API NVD & rate-limit.
- Không lưu thông tin nhạy cảm ngoài CSDL nội bộ (SQLite).

## 12. Kiểm thử
- Unit/Integration tests:
  - `test_workflow.py`: E2E workflow (Scapy + NVD + CVSS + TXT report).
  - `test_orchestrator.py`: Orchestrator integration (localhost).
  - `test_arp.py`: Chẩn đoán ARP trên mạng thực tế.
- Kiểm thử thủ công qua CLI `main.py`.

## 13. Hạn chế & Lưu ý triển khai
- ARP bị ảnh hưởng bởi client isolation/VLAN/firewall → khuyến nghị ICMP.
- Banner grabbing có thể không xác định chính xác version với một số dịch vụ.
- NVD chỉ theo từ khóa, có thể bỏ sót trường hợp đặt tên không chuẩn.
- SYN scan yêu cầu quyền admin (Windows: quyền cao; Linux: sudo).

## 14. Hướng phát triển
- Thêm JSON/HTML report (tùy chọn) với biểu đồ.
- Caching NVD kết quả theo product/version để giảm truy vấn.
- Hỗ trợ UDP scan (DNS/NTB…), OS fingerprint cơ bản.
- Dashboard web xem lịch sử scan & truy vấn tìm kiếm.
- Plugin-based service detection nâng cao.

## 15. Phụ lục
- Ví dụ lệnh:
  - Quét LAN nhanh (ICMP + common ports):
    - `python main.py -t 192.168.1.0/24 -p common -d icmp`
  - Quét một host:
    - `python main.py -t 127.0.0.1 -p "80,443,3306"`
  - Chế độ tương tác:
    - `python main.py --interactive`

---

Tài liệu này phản ánh đúng kiến trúc đã triển khai trong mã nguồn hiện tại (Scapy scanner, NVD-only, CVSS v3.1, TXT reporting) và các thực nghiệm thực tế trên mạng nội bộ (sự khác biệt giữa ICMP/ARP do topology).