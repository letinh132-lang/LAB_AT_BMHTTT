param(
    [switch]$SkipLiveMeasurement,
    [switch]$RunTests
)

$ErrorActionPreference = 'Stop'
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $ProjectRoot
$OriginalTrustStore = $env:DT032_TRUST_STORE_DIR

try {
    $Candidates = @()
    $VenvPython = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
    if (Test-Path -LiteralPath $VenvPython) { $Candidates += $VenvPython }
    $SystemPython = Get-Command python -ErrorAction SilentlyContinue
    if ($SystemPython) { $Candidates += $SystemPython.Source }

    $PythonExe = $null
    foreach ($Candidate in ($Candidates | Select-Object -Unique)) {
        & $Candidate -c "import importlib.util,sys; sys.exit(any(importlib.util.find_spec(m) is None for m in ['yaml','cryptography','matplotlib','bs4','lxml','PIL']))" 2>$null
        if ($LASTEXITCODE -eq 0) { $PythonExe = $Candidate; break }
    }
    if (-not $PythonExe) {
        throw 'Không tìm thấy Python có đủ PyYAML, cryptography, matplotlib, BeautifulSoup, lxml và Pillow. Chọn interpreter đã cài đủ gói trong VS Code.'
    }

    Write-Host "Python: $PythonExe"
    Write-Host "Dự án:  $ProjectRoot"

    function Invoke-Dt032Step {
        param([string]$Label, [string[]]$Arguments)
        Write-Host "`n=== $Label ===" -ForegroundColor Cyan
        & $script:PythonExe @Arguments
        if ($LASTEXITCODE -ne 0) { throw "Bước '$Label' lỗi (exit $LASTEXITCODE). Xem traceback ở trên." }
    }

    Invoke-Dt032Step 'Tái lập bảng từ snapshot TSO đã khóa' @('-m', 'tools.webpki_repro_pipeline')
    Invoke-Dt032Step 'Sinh biểu đồ dữ liệu WebPKI' @('-m', 'tools.plot_webpki_results')
    Invoke-Dt032Step 'Kiểm kê nguồn, prompt và giấy phép' @('-m', 'tools.inventory_dt032_sources')

    if (-not $SkipLiveMeasurement) {
        Invoke-Dt032Step 'Đo HTTPS lab trên loopback, 3 lượt' @('-m', 'tools.measure_live_https_lab', '--repeat', '3')
    } elseif (-not (Test-Path -LiteralPath 'results\dt032_live_measurement\raw_measurements.json')) {
        throw 'Đã chọn -SkipLiveMeasurement nhưng chưa có raw_measurements.json từ lần đo trước.'
    }

    Invoke-Dt032Step 'Dựng báo cáo HTML' @('-m', 'tools.build_dt032_report_html')
    Invoke-Dt032Step 'Xuất báo cáo Word' @('-m', 'tools.export_report_docx')

    if ($RunTests) {
        Invoke-Dt032Step 'Unit test policy' @('-m', 'pytest', 'tests/test_dt032_v3.py', '-q')
        $env:DT032_TRUST_STORE_DIR = (Resolve-Path 'paper_reproduction\trust_stores_2023\trust_stores').Path
        Invoke-Dt032Step 'Kiểm tra toàn vẹn snapshot lịch sử' @('-m', 'pytest', 'tests/test_webpki_paper_reproduction.py', '-q')
    }

    Write-Host "`nHoàn tất. Kết quả: $ProjectRoot\results\webpki_reproduction" -ForegroundColor Green
    Write-Host 'Biểu đồ: root_certificate_counts.png, figure11_fingerprint_venn.png, jaccard_heatmap_2023.png, jaccard_heatmap_latest.png, figure12_history.png, membership_changes.png'
    Write-Host 'Đo lab: results\dt032_live_measurement\raw_measurements.json và observations.csv'
    Write-Host 'Mở thư mục biểu đồ bằng: ii .\results\webpki_reproduction\figures'
}
finally {
    if ($null -eq $OriginalTrustStore) {
        Remove-Item Env:DT032_TRUST_STORE_DIR -ErrorAction SilentlyContinue
    } else {
        $env:DT032_TRUST_STORE_DIR = $OriginalTrustStore
    }
    Pop-Location
}
