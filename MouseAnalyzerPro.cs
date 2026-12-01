/*
 * ============================================================================
 *  MouseAnalyzer Pro v6.1 — 마우스 폴링·지터·끊김·채터링·드래그풀림 자가 점검 툴
 * ============================================================================
 *  [개발 목적 및 기술 스택]
 *  - 순수 C# (.NET Framework 4.x / C# 5.0 문법, WinForms + Win32 P/Invoke) 단일 파일.
 *  - Python/Java 런타임 설치나 사전 빌드된 EXE의 보안 의심 없이,
 *    Windows 내장 csc.exe로 원본 소스를 투명하게 직접 빌드해 실행할 수 있도록 구성.
 *
 *  [소프트웨어 계측의 정확한 범위와 한계 — 필독]
 *  1) 측정 가능한 항목 (PC 수신 패킷 타임스탬프·좌표·버튼 기반)
 *     - 실측 폴링레이트 및 패킷 간격(dt) 분포 (P50 / P95 / P99 / P99.9)
 *     - 패킷 간격 변동폭(Jitter) 및 연속 이동 중 패킷 끊김(Stall) / 몰아치기(Burst)
 *     - OS/전송 패킷 합산(Coalescing) 자동 분리 참고 (Raw Input 4K/8K 오탐 방지)
 *     - 스위치 채터링(초단기 더블클릭, UP->DOWN < 35ms 또는 유지 < 15ms) 및 휠-미들클릭 오입력
 *     - 드래그 풀림 테스트: 홀드 드래그 중 순간 UP->DOWN 재접촉 감지 및 끊김 위치·지속시간(ms) 시각화
 *     - USBPcap 커널 필터 연동 시 Win11 백그라운드 125Hz 병합을 우회한 원본 USB 패킷 수집
 *
 *  2) 소프트웨어만으로 측정 불가능한 항목 (본 버전 v6.0에서 제거 또는 참고치로 격하)
 *     - 물리적 절대 인풋렉(버튼/센서 물리 작동 -> PC/모니터 출력): LDAT·오실로스코프 등 외부 장비 필요
 *     - 물리적 '클릭 씹힘'(스위치 자체가 신호를 안 보낸 경우): PC는 누름 사실 자체를 알 수 없음
 *     - 1us '계측 정확도': 1us(0.001ms)는 타임스탬프·구간 표기 '해상도'이며,
 *       실제 USB 전송은 125us 마이크로프레임과 OS 커널 인터럽트 지터의 영향을 받음
 *     - 갠트리(기계 레일) 없는 센서 축 각도 왜곡 판정: 사람 손목 궤적 편차 때문에 불량 판정 불가
 *
 *  [파일 모듈 구성]
 *  1. NativeMethods          : Raw Input, SetupAPI, HID(hid.dll), USBPcap IOCTL Win32 P/Invoke
 *  2. AnomalyEvent/Result    : 분석 결과 데이터 모델
 *  3. MouseAnalyzerEngine    : CSV 오프라인 분석기 (1us 해상도 히스토그램, 5-패킷 윈도우,
 *                              OS 패킷 합산(Coalescing) 분리 필터, 채터링 탐지)
 *  4. ChartCanvasPanel       : GDI+ 다크모드 4분할 차트 렌더러 (PNG 내보내기)
 *  5. UsbPcapDiscovery       : USB 허브 트리 재귀 탐색 + Windows HID PreparsedData 매칭
 *  6. UsbPcapCaptureSession  : Overlapped 비동기 I/O USBPcap 리더 + 범용 HID/복합동글 디코더
 *  7. PollingTestPanel       : 실시간 150ms 슬라이딩 윈도우 폴링 테스트 패널
 *  8. DragTestPanel          : 실시간 드래그 풀림(스위치 홀드 해제) 궤적 캔버스 및 상태 머신
 *  9. MainForm               : 메인 UI + Zero-Allocation(구조체 큐) 8000Hz CSV 로거
 * ============================================================================
 */

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace MouseAnalyzerPro
{
    // =========================================================================
    // [모듈 1] Win32 Native API / USBPcap IOCTL / HID(hid.dll) P/Invoke 선언부
    // =========================================================================
    static class NativeMethods
    {
        public const int WM_INPUT = 0x00FF;
        public const uint RIM_TYPEMOUSE = 0;
        public const uint RID_INPUT = 0x10000003;
        public const uint RIDEV_INPUTSINK = 0x00000100;
        public const uint RIDEV_REMOVE = 0x00000001;
        public const uint HIGH_PRIORITY_CLASS = 0x00000080;

        public const ushort RI_MOUSE_LEFT_BUTTON_DOWN = 0x0001;
        public const ushort RI_MOUSE_LEFT_BUTTON_UP = 0x0002;
        public const ushort RI_MOUSE_RIGHT_BUTTON_DOWN = 0x0004;
        public const ushort RI_MOUSE_RIGHT_BUTTON_UP = 0x0008;
        public const ushort RI_MOUSE_MIDDLE_BUTTON_DOWN = 0x0010;
        public const ushort RI_MOUSE_MIDDLE_BUTTON_UP = 0x0020;
        public const ushort RI_MOUSE_WHEEL = 0x0400;

        [StructLayout(LayoutKind.Sequential)]
        public struct RAWINPUTDEVICE
        {
            public ushort usUsagePage;
            public ushort usUsage;
            public uint dwFlags;
            public IntPtr hwndTarget;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct RAWINPUTHEADER
        {
            public uint dwType;
            public uint dwSize;
            public IntPtr hDevice;
            public IntPtr wParam;
        }

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool RegisterRawInputDevices(
            [MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 1)] RAWINPUTDEVICE[] pRawInputDevices,
            uint uiNumDevices,
            uint cbSize);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern uint GetRawInputData(
            IntPtr hRawInput,
            uint uiCommand,
            IntPtr pData,
            ref uint pcbSize,
            uint cbSizeHeader);

        [DllImport("user32.dll")]
        public static extern bool SetProcessDPIAware();

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetPriorityClass(IntPtr hProcess, uint dwPriorityClass);

        [DllImport("user32.dll")]
        public static extern IntPtr GetForegroundWindow();

        [DllImport("winmm.dll")]
        public static extern uint timeBeginPeriod(uint uPeriod);

        [DllImport("winmm.dll")]
        public static extern uint timeEndPeriod(uint uPeriod);

        // --- File / Device I/O for USBPcap & USB Hubs ---
        public static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);
        public const uint GENERIC_READ = 0x80000000;
        public const uint GENERIC_WRITE = 0x40000000;
        public const uint FILE_SHARE_READ = 0x00000001;
        public const uint FILE_SHARE_WRITE = 0x00000002;
        public const uint OPEN_EXISTING = 3;
        public const uint FILE_FLAG_OVERLAPPED = 0x40000000;
        public const int ERROR_ACCESS_DENIED = 5;
        public const int ERROR_SHARING_VIOLATION = 32;
        public const int ERROR_IO_PENDING = 997;
        public const uint WAIT_OBJECT_0 = 0x00000000;

        // Verified USB & USBPcap IOCTLs
        public const uint IOCTL_USBPCAP_SETUP_BUFFER = 0x00226000;
        public const uint IOCTL_USBPCAP_START_FILTERING = 0x0022E004;
        public const uint IOCTL_USBPCAP_STOP_FILTERING = 0x0022E008;
        public const uint IOCTL_USBPCAP_GET_HUB_SYMLINK = 0x0022200C;
        public const uint IOCTL_USBPCAP_SET_SNAPLEN_SIZE = 0x00226010;
        public const uint IOCTL_USB_GET_NODE_INFORMATION = 0x00220408;
        public const uint IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION = 0x00220410;
        public const uint IOCTL_USB_GET_NODE_CONNECTION_NAME = 0x00220414;
        public const uint IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX = 0x00220448;

        [StructLayout(LayoutKind.Sequential)]
        public struct OVERLAPPED
        {
            public IntPtr Internal;
            public IntPtr InternalHigh;
            public uint Offset;
            public uint OffsetHigh;
            public IntPtr hEvent;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DeviceIoControl(
            IntPtr hDevice,
            uint dwIoControlCode,
            IntPtr lpInBuffer,
            uint nInBufferSize,
            IntPtr lpOutBuffer,
            uint nOutBufferSize,
            out uint lpBytesReturned,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DeviceIoControl(
            IntPtr hDevice,
            uint dwIoControlCode,
            IntPtr lpInBuffer,
            uint nInBufferSize,
            IntPtr lpOutBuffer,
            uint nOutBufferSize,
            out uint lpBytesReturned,
            ref OVERLAPPED lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool ReadFile(
            IntPtr hFile,
            IntPtr lpBuffer,
            uint nNumberOfBytesToRead,
            out uint lpNumberOfBytesRead,
            ref OVERLAPPED lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetOverlappedResult(
            IntPtr hFile,
            ref OVERLAPPED lpOverlapped,
            out uint lpNumberOfBytesTransferred,
            bool bWait);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CancelIoEx(IntPtr hFile, IntPtr lpOverlapped);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr CreateEventW(
            IntPtr lpEventAttributes,
            bool bManualReset,
            bool bInitialState,
            string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool ResetEvent(IntPtr hEvent);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        // --- SetupAPI & HID.dll for Universal Mouse HID Report Decoding ---
        public const uint DIGCF_PRESENT = 0x00000002;
        public const uint DIGCF_DEVICEINTERFACE = 0x00000010;
        public const uint HIDP_STATUS_SUCCESS = 0x00110000;

        [StructLayout(LayoutKind.Sequential)]
        public struct SP_DEVICE_INTERFACE_DATA
        {
            public uint cbSize;
            public Guid InterfaceClassGuid;
            public uint Flags;
            public IntPtr Reserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct HIDD_ATTRIBUTES
        {
            public uint Size;
            public ushort VendorID;
            public ushort ProductID;
            public ushort VersionNumber;
        }

        [DllImport("hid.dll")]
        public static extern void HidD_GetHidGuid(out Guid hidGuid);

        [DllImport("hid.dll", SetLastError = true)]
        public static extern bool HidD_GetAttributes(IntPtr hidDeviceObject, ref HIDD_ATTRIBUTES attributes);

        [DllImport("hid.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool HidD_GetProductString(IntPtr hidDeviceObject, IntPtr buffer, uint bufferLength);

        [DllImport("hid.dll", SetLastError = true)]
        public static extern bool HidD_GetPreparsedData(IntPtr hidDeviceObject, out IntPtr preparsedData);

        [DllImport("hid.dll", SetLastError = true)]
        public static extern bool HidD_FreePreparsedData(IntPtr preparsedData);

        [DllImport("hid.dll")]
        public static extern uint HidP_GetCaps(IntPtr preparsedData, byte[] capabilities64);

        [DllImport("hid.dll")]
        public static extern uint HidP_GetValueCaps(int reportType, byte[] valueCapsBuf, ref ushort valueCapsLength, IntPtr preparsedData);

        [DllImport("hid.dll")]
        public static extern uint HidP_GetUsageValue(
            int reportType,
            ushort usagePage,
            ushort linkCollection,
            ushort usage,
            out uint usageValue,
            IntPtr preparsedData,
            byte[] report,
            uint reportLength);

        [DllImport("hid.dll")]
        public static extern uint HidP_GetScaledUsageValue(
            int reportType,
            ushort usagePage,
            ushort linkCollection,
            ushort usage,
            out int usageValue,
            IntPtr preparsedData,
            byte[] report,
            uint reportLength);

        [DllImport("hid.dll")]
        public static extern uint HidP_GetUsages(
            int reportType,
            ushort usagePage,
            ushort linkCollection,
            ushort[] usageList,
            ref uint usageLength,
            IntPtr preparsedData,
            byte[] report,
            uint reportLength);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr SetupDiGetClassDevsW(
            ref Guid classGuid,
            string enumerator,
            IntPtr hwndParent,
            uint flags);

        [DllImport("setupapi.dll", SetLastError = true)]
        public static extern bool SetupDiEnumDeviceInterfaces(
            IntPtr deviceInfoSet,
            IntPtr deviceInfoData,
            ref Guid interfaceClassGuid,
            uint memberIndex,
            ref SP_DEVICE_INTERFACE_DATA deviceInterfaceData);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool SetupDiGetDeviceInterfaceDetailW(
            IntPtr deviceInfoSet,
            ref SP_DEVICE_INTERFACE_DATA deviceInterfaceData,
            IntPtr deviceInterfaceDetailData,
            uint deviceInterfaceDetailDataSize,
            out uint requiredSize,
            IntPtr deviceInfoData);

        [DllImport("setupapi.dll", SetLastError = true)]
        public static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);
    }

    public class AnomalyEvent
    {
        public double TimeSec;
        public string Category;
        public string Severity;
        public string ValueText;
        public string Detail;

        public AnomalyEvent(double timeSec, string category, string severity, string valueText, string detail)
        {
            TimeSec = timeSec;
            Category = category;
            Severity = severity;
            ValueText = valueText;
            Detail = detail;
        }
    }

    // =========================================================================
    // [모듈 2] 분석 결과 데이터 모델 (검증 가능한 4대 핵심 지표 중심)
    // =========================================================================
    public class AnalysisResult
    {
        public string FileName = "";
        public string FullPath = "";
        public string GameNote = "";
        public string CaptureMode = "미확인 (이전 형식 CSV)";
        public double DurationSec = 0.0;
        public long TotalPackets = 0;
        public long ActivePackets = 0;
        public int TargetHz = 1000;
        public double TargetDtMs = 1.0;

        // 1. 실측 폴링레이트 및 패킷 간격(dt) 분포
        public double EffectiveHz = 0.0;
        public double MeanDtMs = 0.0;
        public double P50DtMs = 0.0;
        public double P95DtMs = 0.0;
        public double P99DtMs = 0.0;
        public double P999DtMs = 0.0;
        public double InTargetPct = 0.0;
        public double MildDelayPct = 0.0;
        public double SevereDelayPct = 0.0;
        public bool CoalescingDetected = false; // Win11 백그라운드 ~8ms(125Hz) 병합 감지 여부
        public int PollingLevel = 0;            // 0=정상, 1=주의, 2=심각

        // 2. 패킷 간격 지터(Jitter) 및 전송 균일도 (물리 절대 인풋렉 아님)
        public double MeanJitterMs = 0.0;
        public double P50JitterMs = 0.0;
        public double P99JitterMs = 0.0;
        public double WorstStallMs = 0.0;
        public string LagGrade = "데이터 없음";
        public int LagLevel = 0;

        // 3. 이동 중 끊김(Stall)·버스트·OS 패킷 합산·급변(참고)
        public double StallThresholdMs = 15.0;
        public int StallCount = 0;
        public int StallBurstCount = 0;
        public int SprayFreezeCount = 0;
        public int OsCoalesceSpikeCount = 0;    // 동일 방향 비례 확대(OS/전송 패킷 합산, 센서 결함 아님)
        public int XSpikeCount = 0;             // 방향 이탈/단일축 급변 (참고치)
        public int YSpikeCount = 0;
        public int SignFlipCount = 0;           // 고속 이동 중 1패킷 축 급반전 (참고치)
        public int WakeJumpCount = 0;
        public int ZeroDropCount = 0;
        public int SensorLevel = 0;
        public string SensorSummary = "정상";

        // 4. 클릭 채터링(더블클릭)·버튼 상태 이상(참고 — 물리 클릭 씹힘 감지 불가)
        public int LeftClicks = 0;
        public int RightClicks = 0;
        public int MiddleClicks = 0;
        public int WheelEvents = 0;
        public double MinLeftHoldMs = 0.0;
        public double MedLeftHoldMs = 0.0;
        public double MinRightHoldMs = 0.0;
        public double MedRightHoldMs = 0.0;
        public int ClickStateErrCount = 0;      // UP/DOWN 순서 불일치
        public int ClickChatterCount = 0;       // 초단기 재입력(<35ms) 또는 초단기 해제(<15ms)
        public int WheelMidBugCount = 0;        // 휠 스크롤 직후 미들클릭 오입력
        public int ClickLevel = 0;
        public string ClickSummary = "정상";

        // Charts & Details
        public List<AnomalyEvent> Anomalies = new List<AnomalyEvent>();
        public List<double> ChartT = new List<double>();
        public List<double> ChartDt = new List<double>();
        public List<int> ChartX = new List<int>();
        public List<int> ChartY = new List<int>();
        public int[] HistCounts = new int[40];
        public double HistMaxMs = 20.0;
        public string OverallSummary = "";
        public string FullReportText = "";
    }

    // =========================================================================
    // [모듈 3] 오프라인 CSV 정밀 분석 엔진
    // - 1us(0.001ms) 해상도 히스토그램(50,000 bins)으로 O(N) 백분위수 계산
    // - 5-패킷 슬라이딩 윈도우로 끊김(Stall), 버스트, OS 패킷 합산, 축 급반전 구분
    // =========================================================================
    public static class MouseAnalyzerEngine
    {
        private static double HistPercentile(int[] hist, List<double> overflow, double binWidth, double p)
        {
            long total = overflow.Count;
            for (int i = 0; i < hist.Length; i++) total += hist[i];
            if (total == 0) return 0.0;

            long target = (long)(total * p);
            long cum = 0;
            for (int i = 0; i < hist.Length; i++)
            {
                cum += hist[i];
                if (cum >= target)
                {
                    return i * binWidth;
                }
            }
            if (overflow.Count > 0)
            {
                overflow.Sort();
                long baseSum = total - overflow.Count;
                int idx = (int)(target - baseSum);
                if (idx < 0) idx = 0;
                if (idx >= overflow.Count) idx = overflow.Count - 1;
                return overflow[idx];
            }
            return hist.Length * binWidth;
        }

        private static double Median(List<double> values)
        {
            if (values == null || values.Count == 0) return 0.0;
            List<double> copy = new List<double>(values);
            copy.Sort();
            int mid = copy.Count / 2;
            if (copy.Count % 2 == 1) return copy[mid];
            return (copy[mid - 1] + copy[mid]) * 0.5;
        }

        private static int ParseIntSafe(string[] parts, int idx)
        {
            if (idx < 0 || idx >= parts.Length) return 0;
            int v;
            if (int.TryParse(parts[idx].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out v))
                return v;
            return 0;
        }

        private static long ParseLongSafe(string[] parts, int idx)
        {
            if (idx < 0 || idx >= parts.Length) return 0;
            long v;
            if (long.TryParse(parts[idx].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out v))
                return v;
            return 0;
        }

        private struct PacketSample
        {
            public long TUs;
            public double TSec;
            public double DtMs;
            public int X;
            public int Y;
            public int Left;
            public int Right;
            public string Btn;
            public double Dist;
            public double Spd;
        }

        private static double Median4(double a, double b, double c, double d)
        {
            double t;
            if (a > b) { t = a; a = b; b = t; }
            if (c > d) { t = c; c = d; d = t; }
            if (a > c) { t = a; a = c; c = t; }
            if (b > d) { t = b; b = d; d = t; }
            return (b + c) * 0.5;
        }

        public static AnalysisResult AnalyzeCsv(string csvPath, int targetHz, string gameNote)
        {
            AnalysisResult res = new AnalysisResult();
            res.FullPath = csvPath;
            res.FileName = Path.GetFileName(csvPath);
            res.GameNote = gameNote ?? "";
            res.TargetHz = targetHz > 0 ? targetHz : 1000;
            res.TargetDtMs = 1000.0 / res.TargetHz;

            // Quick peek up to 300 active packets to detect OS 125Hz background coalescing
            bool peekCoalesced = false;
            double peekMed = res.TargetDtMs;
            try
            {
                using (StreamReader psr = new StreamReader(csvPath, Encoding.UTF8))
                {
                    // 메타데이터 주석(#) 및 CSV 헤더 줄 건너뛰기
                    string firstLine;
                    while ((firstLine = psr.ReadLine()) != null)
                    {
                        if (firstLine.StartsWith("#")) continue;
                        break;
                    }
                    List<double> sampleDts = new List<double>(300);
                    long prevT = -1;
                    string pl;
                    int scanned = 0;
                    while ((pl = psr.ReadLine()) != null && sampleDts.Count < 300 && scanned < 4000)
                    {
                        if (pl.Length == 0 || pl[0] == '#') continue;
                        scanned++;
                        string[] pp = pl.Split(',');
                        if (pp.Length < 3) continue;
                        long curT = ParseLongSafe(pp, 0);
                        int sx = ParseIntSafe(pp, 1);
                        int sy = ParseIntSafe(pp, 2);
                        if (prevT >= 0 && (sx != 0 || sy != 0))
                        {
                            double d = (curT - prevT) / 1000.0;
                            if (d >= 0.02 && d <= 25.0) sampleDts.Add(d);
                        }
                        prevT = curT;
                    }
                    if (sampleDts.Count >= 20)
                    {
                        peekMed = Median(sampleDts);
                        if (res.TargetHz >= 500 && peekMed >= 6.5 && peekMed <= 9.5) peekCoalesced = true;
                    }
                }
            }
            catch { }

            double effDt = peekCoalesced ? peekMed : res.TargetDtMs;
            // Adaptive thresholds scaled properly across 500Hz ~ 8000Hz and coalesced 125Hz
            res.StallThresholdMs = peekCoalesced ? 24.0 : Math.Max(10.0, Math.Min(24.0, res.TargetDtMs * 15.0));
            double burstDtLimit = peekCoalesced ? 2.0 : Math.Max(0.03, res.TargetDtMs * 0.35);
            double idleCutoffMs = peekCoalesced ? 30.0 : Math.Max(20.0, res.TargetDtMs * 20.0);
            double satMinSpd = peekCoalesced ? 0.3 : (1.5 / effDt);
            double sevDtLimit = Math.Max(2.0, effDt * 3.5);
            double tol = Math.Max(0.20, effDt * 0.30);

            // 0.001ms (1us) bins up to 50ms for exact 500~8000Hz precision
            const double BIN_W = 0.001;
            const int N_BINS = 50000;
            int[] dtHist = new int[N_BINS];
            List<double> dtOver = new List<double>();
            int[] jitHist = new int[N_BINS];
            List<double> jitOver = new List<double>();

            long inTargetCnt = 0;
            long mildDelayCnt = 0;
            long severeDelayCnt = 0;
            double dtSum = 0.0;
            double jitSum = 0.0;
            long jitCnt = 0;

            bool hasFirst = false;
            long tFirst = 0;
            long tLast = 0;

            bool hasPrev = false;
            long ptUs = 0;
            int px = 0, py = 0;
            string pbtn = "";
            double prevDtMs = -1.0;
            double prevSpd = 0.0;

            // O(1) memory 5-packet sliding window for accurate spike/stall/freeze detection
            PacketSample[] win5 = new PacketSample[5];
            int winCount = 0;

            // (v6.0) 갠트리 없는 손 스와이프 각도 왜곡 판정은 물리적 근거가 부족하므로 제거됨

            // Button state tracking: 0=left, 1=right, 2=middle
            long[] lastDownUs = new long[] { -1, -1, -1 };
            long[] lastUpUs = new long[] { -1, -1, -1 };
            int[] btnState = new int[] { 0, 0, 0 };
            List<double> leftHolds = new List<double>();
            List<double> rightHolds = new List<double>();
            double lastWheelT = -999.0;

            long fileBytes = new FileInfo(csvPath).Length;
            long estRows = Math.Max(1, fileBytes / 24);
            int chartStride = (int)Math.Max(1, estRows / 3500);

            int idxTime = 0, idxX = 1, idxY = 2, idxLeft = 3, idxRight = -1, idxMid = -1, idxBtn = 4, idxWheel = -1;

            using (StreamReader sr = new StreamReader(csvPath, Encoding.UTF8))
            {
                // 선택적 메타데이터 주석(# capture_mode=...) 읽기 (이전 버전 CSV와 100% 호환)
                string headerLine = null;
                while ((headerLine = sr.ReadLine()) != null)
                {
                    if (headerLine.StartsWith("#"))
                    {
                        if (headerLine.IndexOf("capture_mode=", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            int eq = headerLine.IndexOf('=');
                            if (eq >= 0 && eq + 1 < headerLine.Length)
                                res.CaptureMode = headerLine.Substring(eq + 1).Trim();
                        }
                        continue;
                    }
                    if (headerLine.Trim().Length == 0) continue;
                    break;
                }
                if (string.IsNullOrEmpty(headerLine))
                {
                    res.OverallSummary = "CSV 파일이 비어 있습니다.";
                    res.FullReportText = res.OverallSummary;
                    return res;
                }

                string[] headers = headerLine.Split(',');
                idxTime = -1; idxX = -1; idxY = -1; idxLeft = -1; idxRight = -1; idxMid = -1; idxBtn = -1; idxWheel = -1;
                for (int i = 0; i < headers.Length; i++)
                {
                    string h = headers[i].Trim().ToLowerInvariant();
                    if (h == "elapsed_us") idxTime = i;
                    else if (h == "x") idxX = i;
                    else if (h == "y") idxY = i;
                    else if (h == "left") idxLeft = i;
                    else if (h == "right") idxRight = i;
                    else if (h == "middle") idxMid = i;
                    else if (h == "button_event") idxBtn = i;
                    else if (h == "wheel") idxWheel = i;
                }

                if (idxTime < 0 || idxX < 0 || idxY < 0)
                {
                    res.OverallSummary = "지원되지 않는 CSV 형식입니다. (elapsed_us, x, y 열이 필요합니다)";
                    res.FullReportText = res.OverallSummary;
                    return res;
                }

                string line;
                while ((line = sr.ReadLine()) != null)
                {
                    if (line.Length == 0 || line[0] == '#') continue;
                    string[] parts = line.Split(',');
                    if (parts.Length < 3) continue;

                    long tUs = ParseLongSafe(parts, idxTime);
                    int x = ParseIntSafe(parts, idxX);
                    int y = ParseIntSafe(parts, idxY);
                    int left = ParseIntSafe(parts, idxLeft);
                    int right = ParseIntSafe(parts, idxRight);
                    int wheel = ParseIntSafe(parts, idxWheel);
                    string btn = (idxBtn >= 0 && idxBtn < parts.Length) ? parts[idxBtn].Trim() : "";

                    if (!hasFirst)
                    {
                        tFirst = tUs;
                        hasFirst = true;
                    }
                    tLast = tUs;
                    double tSec = (tUs - tFirst) / 1000000.0;
                    res.TotalPackets++;

                    if (wheel != 0)
                    {
                        res.WheelEvents++;
                        lastWheelT = tSec;
                    }

                    double dtMs = 0.0;
                    double dist = Math.Sqrt((double)x * x + (double)y * y);
                    double spd = 0.0;

                    if (hasPrev)
                    {
                        dtMs = (tUs - ptUs) / 1000.0;
                        if (dtMs < 0) dtMs = 0.0;
                        double pdist = Math.Sqrt((double)px * px + (double)py * py);
                        spd = dtMs > 0.02 ? (dist / dtMs) : 0.0;

                        bool isNotable = (dtMs >= res.StallThresholdMs && dtMs <= 600.0) || (Math.Abs(x) >= 160) || (Math.Abs(y) >= 35);
                        if ((isNotable || (res.TotalPackets % chartStride == 0)) && res.ChartT.Count < 8000)
                        {
                            res.ChartT.Add(tSec);
                            res.ChartDt.Add(Math.Min(dtMs, 250.0));
                            res.ChartX.Add(x);
                            res.ChartY.Add(y);
                        }

                        // 1) Saturated Polling & Latency stats (exclude slow count-starved 1-count micro-aiming gaps)
                        bool isSatPolling = (dist > 0.0) && (btn.Length == 0) && (pbtn.Length == 0) && (
                            (dtMs <= effDt * 1.6) ||
                            (pdist >= 2.0 && dist >= 2.0 && prevSpd >= satMinSpd && dtMs <= idleCutoffMs)
                        );
                        if (isSatPolling)
                        {
                            res.ActivePackets++;
                            dtSum += dtMs;
                            int b = (int)Math.Round(dtMs / BIN_W);
                            if (b >= 0 && b < N_BINS) dtHist[b]++;
                            else dtOver.Add(dtMs);

                            if (Math.Abs(dtMs - res.TargetDtMs) <= tol) inTargetCnt++;
                            else if (dtMs <= sevDtLimit) mildDelayCnt++;
                            else severeDelayCnt++;

                            if (prevDtMs > 0.0 && prevDtMs <= effDt * 1.6 && pdist > 0.0)
                            {
                                double jit = Math.Abs(dtMs - prevDtMs);
                                jitSum += jit;
                                jitCnt++;
                                int jb = (int)Math.Round(jit / BIN_W);
                                if (jb >= 0 && jb < N_BINS) jitHist[jb]++;
                                else jitOver.Add(jit);
                            }
                        }

                        // 2) 클릭 채터링(초단기 더블클릭), 버튼 상태 꼬임, 휠-미들클릭 오입력 탐지
                        //    ※ 주의: 스위치 물리 고장으로 신호 자체가 PC에 안 올라온 '물리 클릭 씹힘'은 소프트웨어로 감지 불가
                        if (btn.Length > 0)
                        {
                            string[] evs = btn.Split('|');
                            for (int ei = 0; ei < evs.Length; ei++)
                            {
                                string ev = evs[ei];
                                int bIdx = -1;
                                bool isDown = false;
                                string bLabel = "";

                                if (ev == "left_down") { bIdx = 0; isDown = true; bLabel = "좌클릭"; }
                                else if (ev == "left_up") { bIdx = 0; isDown = false; bLabel = "좌클릭"; }
                                else if (ev == "right_down") { bIdx = 1; isDown = true; bLabel = "우클릭"; }
                                else if (ev == "right_up") { bIdx = 1; isDown = false; bLabel = "우클릭"; }
                                else if (ev == "middle_down") { bIdx = 2; isDown = true; bLabel = "휠클릭"; }
                                else if (ev == "middle_up") { bIdx = 2; isDown = false; bLabel = "휠클릭"; }

                                if (bIdx >= 0)
                                {
                                    if (isDown)
                                    {
                                        if (bIdx == 0) res.LeftClicks++;
                                        else if (bIdx == 1) res.RightClicks++;
                                        else res.MiddleClicks++;

                                        // 이미 눌린 상태에서 DOWN이 중복 수신된 경우 (전송 누락 또는 상태 불일치)
                                        if (btnState[bIdx] == 1)
                                        {
                                            res.ClickStateErrCount++;
                                            if (res.Anomalies.Count < 3000)
                                                res.Anomalies.Add(new AnomalyEvent(tSec, "버튼 상태 불일치", "주의", bLabel + " 중복 DOWN", "이전 UP 이벤트 미수신 (전송 드롭 또는 포커스 전환 참고)"));
                                        }
                                        btnState[bIdx] = 1;

                                        // UP -> DOWN 간격이 35ms 미만이면 스위치 채터링(비정상 더블클릭) 의심
                                        if (lastUpUs[bIdx] >= 0)
                                        {
                                            double gapMs = (tUs - lastUpUs[bIdx]) / 1000.0;
                                            if (gapMs < 35.0)
                                            {
                                                res.ClickChatterCount++;
                                                if (res.Anomalies.Count < 3000)
                                                    res.Anomalies.Add(new AnomalyEvent(tSec, "클릭 채터링 의심", "주의", string.Format("{0:F1} ms", gapMs), bLabel + " UP->DOWN 초단기 재입력 (<35ms)"));
                                            }
                                        }
                                        lastDownUs[bIdx] = tUs;

                                        // 휠 스크롤 직후(120ms 이내) 의도치 않은 미들클릭 오입력 감지
                                        if (bIdx == 2 && (tSec - lastWheelT) <= 0.12)
                                        {
                                            res.WheelMidBugCount++;
                                            if (res.Anomalies.Count < 3000)
                                                res.Anomalies.Add(new AnomalyEvent(tSec, "휠-미들클릭 오입력", "주의", "스크롤 직후 클릭", "휠 스크롤 직후 120ms 이내 미들클릭 입력 감지"));
                                        }
                                    }
                                    else
                                    {
                                        // DOWN 기록 없이 UP이 중복 수신된 경우
                                        if (btnState[bIdx] == 0 && lastDownUs[bIdx] >= 0)
                                        {
                                            res.ClickStateErrCount++;
                                            if (res.Anomalies.Count < 3000)
                                                res.Anomalies.Add(new AnomalyEvent(tSec, "버튼 상태 불일치", "주의", bLabel + " 중복 UP", "이전 DOWN 이벤트 미수신 (전송 드롭 참고)"));
                                        }
                                        btnState[bIdx] = 0;

                                        if (lastDownUs[bIdx] >= 0)
                                        {
                                            double holdMs = (tUs - lastDownUs[bIdx]) / 1000.0;
                                            if (bIdx == 0 && leftHolds.Count < 50000) leftHolds.Add(holdMs);
                                            else if (bIdx == 1 && rightHolds.Count < 50000) rightHolds.Add(holdMs);

                                            // DOWN -> UP 유지 시간이 15ms 미만이면 스위치 바운스/채터링 의심
                                            if (holdMs < 15.0)
                                            {
                                                res.ClickChatterCount++;
                                                if (res.Anomalies.Count < 3000)
                                                    res.Anomalies.Add(new AnomalyEvent(tSec, "초단기 클릭 풀림", "주의", string.Format("유지 {0:F1} ms", holdMs), bLabel + " 15ms 미만 초단기 해제 (채터링 의심)"));
                                            }
                                        }
                                        lastUpUs[bIdx] = tUs;
                                    }
                                }
                            }
                        }

                        prevDtMs = dtMs;
                        prevSpd = spd;
                    }

                    // Push into 5-packet sliding window and evaluate center packet p2
                    PacketSample curPkt = new PacketSample();
                    curPkt.TUs = tUs;
                    curPkt.TSec = tSec;
                    curPkt.DtMs = dtMs;
                    curPkt.X = x;
                    curPkt.Y = y;
                    curPkt.Left = left;
                    curPkt.Right = right;
                    curPkt.Btn = btn;
                    curPkt.Dist = dist;
                    curPkt.Spd = spd;

                    if (winCount < 5)
                    {
                        win5[winCount] = curPkt;
                        winCount++;
                    }
                    else
                    {
                        win5[0] = win5[1];
                        win5[1] = win5[2];
                        win5[2] = win5[3];
                        win5[3] = win5[4];
                        win5[4] = curPkt;
                    }

                    if (winCount == 5)
                    {
                        PacketSample p0 = win5[0];
                        PacketSample p1 = win5[1];
                        PacketSample p2 = win5[2];
                        PacketSample p3 = win5[3];
                        PacketSample p4 = win5[4];

                        // A) Mid-Motion Stall (filters out voluntary slow-down stops, mouse lifts, and >600ms rests)
                        double minStallDist = peekCoalesced ? 6.0 : Math.Max(3.0, 4.0 * Math.Min(1.0, effDt));
                        double minStallSpd = peekCoalesced ? 0.8 : 2.5;
                        if (p2.DtMs >= res.StallThresholdMs && p2.DtMs <= 600.0 && p2.Btn.Length == 0 && p1.Btn.Length == 0)
                        {
                            bool sameDir = (p1.X * p2.X + p1.Y * p2.Y) > 0;
                            bool notDecel = (p1.Dist >= p0.Dist * 0.45) || (p1.Dist >= 8.0);
                            bool prevMoving = (p1.Dist >= minStallDist && p1.Spd >= minStallSpd && notDecel);
                            bool afterMoving = (p2.Dist >= minStallDist && (sameDir || p2.Dist >= 25.0) && p3.Dist >= 3.0);
                            if (prevMoving && afterMoving)
                            {
                                res.StallCount++;
                                if (p2.DtMs > res.WorstStallMs) res.WorstStallMs = p2.DtMs;
                                if (res.Anomalies.Count < 3000)
                                {
                                    string sev = p2.DtMs >= 45.0 ? "심각" : "주의";
                                    res.Anomalies.Add(new AnomalyEvent(
                                        p2.TSec, "패킷 끊김(Stall)", sev,
                                        string.Format("{0:F1} ms", p2.DtMs),
                                        string.Format("이동 중 입력 정지 후 ({0:+0;-0;0}, {1:+0;-0;0}) [L={2} R={3}]", p2.X, p2.Y, p2.Left, p2.Right)));
                                }
                            }
                        }

                        // B) True Stall + Buffer Flush Burst (must arrive FAR faster than target polling period!)
                        if (p1.DtMs >= res.StallThresholdMs && p1.DtMs <= 600.0 &&
                            p2.DtMs > 0.0 && p2.DtMs < burstDtLimit &&
                            p2.Dist >= 6.0 && p2.Btn.Length == 0 && p1.Btn.Length == 0)
                        {
                            if (p1.Dist >= 3.0 && (p1.X * p2.X + p1.Y * p2.Y) > 0)
                            {
                                res.StallBurstCount++;
                                if (p1.DtMs > res.WorstStallMs) res.WorstStallMs = p1.DtMs;
                                if (res.Anomalies.Count < 3000)
                                {
                                    res.Anomalies.Add(new AnomalyEvent(
                                        p2.TSec, "버퍼 몰아치기(Burst)", "심각",
                                        string.Format("{0:F1}ms -> {1:F2}ms", p1.DtMs, p2.DtMs),
                                        string.Format("멈춤 직후 비정상 패킷 폭주 ({0:+0;-0;0}, {1:+0;-0;0}) [L={2} R={3}]", p2.X, p2.Y, p2.Left, p2.Right)));
                                }
                            }
                        }

                        // C) True Mid-Spray Freeze (requires active tracking/recoil BEFORE & AFTER, ignores stationary holds!)
                        if (p2.DtMs >= 50.0 && p2.DtMs <= 600.0 &&
                            p2.Left == 1 && p1.Left == 1 && p2.Btn.Length == 0 && p1.Btn.Length == 0)
                        {
                            double prevSum = p0.Dist + p1.Dist;
                            double nextSum = p2.Dist + p3.Dist;
                            if (prevSum >= 4.0 && nextSum >= 4.0 && p1.DtMs <= idleCutoffMs && p3.DtMs <= idleCutoffMs)
                            {
                                res.SprayFreezeCount++;
                                if (p2.DtMs > res.WorstStallMs) res.WorstStallMs = p2.DtMs;
                                if (res.Anomalies.Count < 3000)
                                {
                                    res.Anomalies.Add(new AnomalyEvent(
                                        p2.TSec, "사격 중 프리징", "심각",
                                        string.Format("{0:F1} ms", p2.DtMs),
                                        string.Format("사격 트래킹/반동 제어 중 입력 멈춤, 직후 ({0:+0;-0;0}, {1:+0;-0;0}) [R={2}]", p2.X, p2.Y, p2.Right)));
                                }
                            }
                        }

                        // D) 5-패킷 이웃 중앙값 기반 급변 탐지 + [v6.0 핵심] OS 패킷 합산(Coalescing) 자동 분리
                        //    - Windows Raw Input(WM_INPUT) 4K/8K 환경에서는 UI/훅이 1~2ms만 밀려도 정상 패킷 5~12개가
                        //      1개 패킷으로 합산되어 들어옴. 이때 이동 벡터는 원래 방향 그대로(코사인 유사도 >= 0.88) 크기만 N배 커짐.
                        //    - 따라서 '같은 방향 비례 확대'는 센서 결함이 아닌 [OS/전송 패킷 합산(참고)]으로 분리해 오탐 방지!
                        if (p2.Btn.Length == 0 && p1.Btn.Length == 0 && p2.DtMs >= 0.05 && p2.DtMs <= effDt * 2.5)
                        {
                            if (p0.DtMs >= 0.05 && p0.DtMs <= idleCutoffMs && p0.Btn.Length == 0 &&
                                p1.DtMs >= 0.05 && p1.DtMs <= idleCutoffMs &&
                                p3.DtMs >= 0.05 && p3.DtMs <= idleCutoffMs && p3.Btn.Length == 0 &&
                                p4.DtMs >= 0.05 && p4.DtMs <= idleCutoffMs && p4.Btn.Length == 0)
                            {
                                double medX = Median4(p0.X, p1.X, p3.X, p4.X);
                                double medY = Median4(p0.Y, p1.Y, p3.Y, p4.Y);
                                int maxNbX = Math.Max(Math.Max(Math.Abs(p0.X), Math.Abs(p1.X)), Math.Max(Math.Abs(p3.X), Math.Abs(p4.X)));
                                int maxNbY = Math.Max(Math.Max(Math.Abs(p0.Y), Math.Abs(p1.Y)), Math.Max(Math.Abs(p3.Y), Math.Abs(p4.Y)));

                                double minYJump = Math.Max(14.0, 20.0 * Math.Min(1.0, effDt));
                                double minXJump = Math.Max(45.0, 65.0 * Math.Min(1.0, effDt));
                                double vy = p2.Y / p2.DtMs;
                                double vx = p2.X / p2.DtMs;

                                bool yJump = (Math.Abs(p2.Y) >= minYJump &&
                                    Math.Abs(p2.Y - medY) >= Math.Max(minYJump, Math.Abs(medY) * 3.0) &&
                                    Math.Abs(p2.Y) >= maxNbY * 2.2 &&
                                    Math.Abs(vy) >= 15.0);

                                bool xJump = (Math.Abs(p2.X) >= minXJump &&
                                    Math.Abs(p2.X - medX) >= Math.Max(minXJump, Math.Abs(medX) * 3.0) &&
                                    Math.Abs(p2.X) >= maxNbX * 2.2 &&
                                    Math.Abs(vx) >= 60.0);

                                if (xJump || yJump)
                                {
                                    // 이웃 이동 벡터(medX, medY)와 현재 패킷(p2.X, p2.Y)의 방향 일치도(코사인 유사도) 계산
                                    double nbMag = Math.Sqrt(medX * medX + medY * medY);
                                    double pMag = Math.Sqrt((double)p2.X * p2.X + (double)p2.Y * p2.Y);
                                    double cosSim = (nbMag >= 1.5 && pMag >= 1.5) ? ((p2.X * medX + p2.Y * medY) / (nbMag * pMag)) : 0.0;

                                    // 원래 이동 방향과 거의 동일(cos >= 0.88, 약 28도 이내)하게 N배 커진 경우 -> OS/전송 패킷 합산!
                                    if (nbMag >= 2.0 && cosSim >= 0.88)
                                    {
                                        res.OsCoalesceSpikeCount++;
                                        if (res.Anomalies.Count < 3000)
                                        {
                                            double scale = pMag / nbMag;
                                            res.Anomalies.Add(new AnomalyEvent(
                                                p2.TSec, "OS/전송 패킷 합산", "참고",
                                                string.Format("약 {0:F1}배 누적", scale),
                                                string.Format("dt={0:F2}ms 동일 방향 누적 ({1:+0;-0;0}, {2:+0;-0;0}) — Raw Input 4K/8K 병합 가능성", p2.DtMs, p2.X, p2.Y)));
                                        }
                                    }
                                    else
                                    {
                                        // 기존 진행 방향과 어긋난 비정상 단일 패킷 급변 (참고치)
                                        if (yJump)
                                        {
                                            res.YSpikeCount++;
                                            if (res.Anomalies.Count < 3000)
                                            {
                                                res.Anomalies.Add(new AnomalyEvent(
                                                    p2.TSec, "Y축 방향 이탈 급변", "주의",
                                                    string.Format("Y={0:+0;-0;0} (주변 {1:+0.0;-0.0;0})", p2.Y, medY),
                                                    string.Format("dt={0:F2}ms 진행 방향과 다른 수직 급변 ({1:+0;-0;0}, {2:+0;-0;0})", p2.DtMs, p2.X, p2.Y)));
                                            }
                                        }
                                        if (xJump)
                                        {
                                            res.XSpikeCount++;
                                            if (res.Anomalies.Count < 3000)
                                            {
                                                res.Anomalies.Add(new AnomalyEvent(
                                                    p2.TSec, "X축 방향 이탈 급변", "주의",
                                                    string.Format("X={0:+0;-0;0} (주변 {1:+0.0;-0.0;0})", p2.X, medX),
                                                    string.Format("dt={0:F2}ms 진행 방향과 다른 수평 급변 ({1:+0;-0;0}, {2:+0;-0;0})", p2.DtMs, p2.X, p2.Y)));
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // E) Isolated Wake-up / LOD Landing Jump (normal fast flick from rest is excluded)
                        if (p2.DtMs >= 100.0 && p2.Btn.Length == 0)
                        {
                            bool vertJump = (Math.Abs(p2.Y) >= 18 && Math.Abs(p3.Y) <= Math.Abs(p2.Y) * 0.30 && Math.Abs(p2.Y) > Math.Abs(p2.X) * 1.5);
                            bool hugeJump = (p2.Dist >= 50.0 && p3.Dist <= p2.Dist * 0.25);
                            if (vertJump || hugeJump)
                            {
                                res.WakeJumpCount++;
                                if (res.Anomalies.Count < 3000)
                                {
                                    res.Anomalies.Add(new AnomalyEvent(
                                        p2.TSec, "정지/착지 직후 튐", "주의",
                                        string.Format("({0:+0;-0;0}, {1:+0;-0;0})", p2.X, p2.Y),
                                        string.Format("{0:F1}ms 정지/착지 직후 단일 패킷 고립 튐", p2.DtMs)));
                                }
                            }
                        }

                        // F) Mid-swipe Axis Inversion & (0, 0) Drop
                        if (p2.Btn.Length == 0 && p1.Btn.Length == 0 &&
                            p1.DtMs <= idleCutoffMs && p2.DtMs <= idleCutoffMs && p3.DtMs <= idleCutoffMs)
                        {
                            if (p1.X * p3.X > 0 && Math.Abs(p1.X) >= 15 && Math.Abs(p3.X) >= 15 && p2.X * p1.X < 0 && Math.Abs(p2.X) >= 5)
                            {
                                res.SignFlipCount++;
                                if (res.Anomalies.Count < 3000)
                                    res.Anomalies.Add(new AnomalyEvent(p2.TSec, "X축 급반전", "심각", string.Format("{0}->{1}->{2}", p1.X, p2.X, p3.X), "고속 이동 중 X축 방향 1패킷 역전"));
                            }
                            if (p1.Y * p3.Y > 0 && Math.Abs(p1.Y) >= 12 && Math.Abs(p3.Y) >= 12 && p2.Y * p1.Y < 0 && Math.Abs(p2.Y) >= 5)
                            {
                                res.SignFlipCount++;
                                if (res.Anomalies.Count < 3000)
                                    res.Anomalies.Add(new AnomalyEvent(p2.TSec, "Y축 상하 반전", "심각", string.Format("{0}->{1}->{2}", p1.Y, p2.Y, p3.Y), "이동 중 Y축 방향 급반전"));
                            }
                            if (Math.Abs(p1.X) >= 15 && Math.Abs(p3.X) >= 15 && p2.X == 0 && p2.Y == 0)
                            {
                                res.ZeroDropCount++;
                                if (res.Anomalies.Count < 3000)
                                    res.Anomalies.Add(new AnomalyEvent(p2.TSec, "(0,0) 패킷 드롭", "주의", string.Format("{0}->0->{1}", p1.X, p3.X), "빠른 이동 중 좌표 0 드롭 발생"));
                            }
                        }
                    }

                    ptUs = tUs;
                    px = x;
                    py = y;
                    pbtn = btn;
                    hasPrev = true;
                }
            }

            if (res.TotalPackets < 5 || !hasFirst)
            {
                res.OverallSummary = "분석할 마우스 패킷이 충분하지 않습니다.";
                res.FullReportText = res.OverallSummary;
                return res;
            }

            res.DurationSec = (tLast - tFirst) / 1000000.0;
            res.P50DtMs = HistPercentile(dtHist, dtOver, BIN_W, 0.50);
            res.P95DtMs = HistPercentile(dtHist, dtOver, BIN_W, 0.95);
            res.P99DtMs = HistPercentile(dtHist, dtOver, BIN_W, 0.99);
            res.P999DtMs = HistPercentile(dtHist, dtOver, BIN_W, 0.999);
            res.MeanDtMs = res.ActivePackets > 0 ? (dtSum / res.ActivePackets) : 0.0;
            res.EffectiveHz = res.P50DtMs > 0.0 ? (1000.0 / res.P50DtMs) : 0.0;

            if (res.ActivePackets > 0)
            {
                res.InTargetPct = (double)inTargetCnt / res.ActivePackets * 100.0;
                res.MildDelayPct = (double)mildDelayCnt / res.ActivePackets * 100.0;
                res.SevereDelayPct = (double)severeDelayCnt / res.ActivePackets * 100.0;
            }

            res.P50JitterMs = HistPercentile(jitHist, jitOver, BIN_W, 0.50);
            res.P99JitterMs = HistPercentile(jitHist, jitOver, BIN_W, 0.99);
            res.MeanJitterMs = jitCnt > 0 ? (jitSum / jitCnt) : 0.0;
            res.CoalescingDetected = (res.TargetHz >= 500) && (res.P50DtMs >= 6.5 && res.P50DtMs <= 9.5);

            // Build display histogram (40 bins, adaptive max)
            res.HistMaxMs = res.P50DtMs <= 0.65 ? 2.0 : (res.P50DtMs <= 2.5 ? 5.0 : 20.0);
            double dispBinW = res.HistMaxMs / res.HistCounts.Length;
            for (int i = 0; i < N_BINS; i++)
            {
                if (dtHist[i] == 0) continue;
                double msVal = i * BIN_W;
                int dIdx = (int)(msVal / dispBinW);
                if (dIdx >= res.HistCounts.Length) dIdx = res.HistCounts.Length - 1;
                res.HistCounts[dIdx] += dtHist[i];
            }
            res.HistCounts[res.HistCounts.Length - 1] += dtOver.Count;

            // Polling status
            if (res.CoalescingDetected || res.SevereDelayPct >= 5.0) res.PollingLevel = 1;
            if (!res.CoalescingDetected && res.SevereDelayPct >= 15.0) res.PollingLevel = 2;

            // Latency Grade (calibrated for 500Hz~8000Hz healthy vs defective mice)
            if (res.StallBurstCount >= 1 || res.SprayFreezeCount >= 2 || (res.StallCount >= 3 && res.WorstStallMs >= 35.0) || (!res.CoalescingDetected && res.SevereDelayPct >= 10.0))
            {
                res.LagGrade = "심각 (스톨/버스트 검출)";
                res.LagLevel = 2;
            }
            else if (res.StallCount >= 1 || res.SprayFreezeCount == 1 || (!res.CoalescingDetected && (res.P99DtMs > Math.Max(3.5, res.TargetDtMs * 3.5) || res.SevereDelayPct >= 3.0)))
            {
                res.LagGrade = "주의 (간헐적 지연 감지)";
                res.LagLevel = 1;
            }
            else if (!res.CoalescingDetected && res.P99DtMs <= Math.Max(1.6, res.TargetDtMs * 1.6) && res.P99JitterMs <= Math.Max(0.6, res.TargetDtMs * 0.6))
            {
                res.LagGrade = "최상 (매우 균일)";
                res.LagLevel = 0;
            }
            else
            {
                res.LagGrade = "양호 (실사용 안정)";
                res.LagLevel = 0;
            }

            // 3. 이동 중 끊김(Stall) / 버스트 / 방향 이탈 급변 평가
            //    ※ OS 패킷 합산(OsCoalesceSpikeCount)은 센서 불량 등급에 포함하지 않고 참고치로만 별도 표기
            int dirSpikeSum = res.XSpikeCount + res.YSpikeCount;
            if (res.StallBurstCount >= 1 || res.SprayFreezeCount >= 2 || res.SignFlipCount >= 2)
            {
                res.SensorLevel = 2;
                res.SensorSummary = string.Format("점검 필요 (버스트 {0} / 프리징 {1})", res.StallBurstCount, res.SprayFreezeCount);
            }
            else if (res.StallCount >= 1 || res.SprayFreezeCount == 1 || dirSpikeSum >= 1 || res.SignFlipCount == 1 || res.WakeJumpCount >= 1 || res.ZeroDropCount >= 1)
            {
                res.SensorLevel = 1;
                res.SensorSummary = string.Format("참고 이상 (끊김 {0} / 급변 {1})", res.StallCount + res.SprayFreezeCount, dirSpikeSum + res.WakeJumpCount);
            }
            else if (res.OsCoalesceSpikeCount > 0)
            {
                res.SensorLevel = 0;
                res.SensorSummary = string.Format("정상 (OS 합산 {0}회 참고)", res.OsCoalesceSpikeCount);
            }
            else
            {
                res.SensorLevel = 0;
                res.SensorSummary = "정상 (이상 없음)";
            }

            // 4. 클릭 채터링(더블클릭) 및 버튼 상태 평가
            if (leftHolds.Count > 0)
            {
                leftHolds.Sort();
                res.MinLeftHoldMs = leftHolds[0];
                res.MedLeftHoldMs = leftHolds[leftHolds.Count / 2];
            }
            if (rightHolds.Count > 0)
            {
                rightHolds.Sort();
                res.MinRightHoldMs = rightHolds[0];
                res.MedRightHoldMs = rightHolds[rightHolds.Count / 2];
            }

            if (res.ClickChatterCount >= 2 || res.WheelMidBugCount >= 1)
            {
                res.ClickLevel = 2;
                res.ClickSummary = string.Format("채터링/오입력 의심 ({0}회)", res.ClickChatterCount + res.WheelMidBugCount);
            }
            else if (res.ClickChatterCount == 1 || res.ClickStateErrCount > 0)
            {
                res.ClickLevel = 1;
                res.ClickSummary = string.Format("단발 주의 (채터링 {0} / 상태 {1})", res.ClickChatterCount, res.ClickStateErrCount);
            }
            else
            {
                res.ClickLevel = 0;
                res.ClickSummary = "정상 (채터링 미감지)";
            }

            // 종합 요약 문구 생성 (과장된 하드웨어 단정 배제, 측정 사실 중심 서술)
            StringBuilder osb = new StringBuilder();
            if (res.LagLevel == 2 || res.SensorLevel == 2 || res.ClickLevel == 2)
            {
                osb.Append("[점검 참고] ");
                List<string> issues = new List<string>();
                if (res.StallBurstCount > 0) issues.Add(string.Format("끊김 직후 버스트({0}회)", res.StallBurstCount));
                if (res.SprayFreezeCount > 0) issues.Add(string.Format("사격 중 패킷 정지({0}회)", res.SprayFreezeCount));
                if (res.SignFlipCount > 0) issues.Add(string.Format("고속 이동 중 축 급반전({0}회)", res.SignFlipCount));
                if (res.ClickChatterCount >= 2) issues.Add(string.Format("초단기 더블클릭/채터링 의심({0}회)", res.ClickChatterCount));
                if (res.WheelMidBugCount > 0) issues.Add(string.Format("휠-미들클릭 오입력({0}회)", res.WheelMidBugCount));
                if (issues.Count == 0 && res.WorstStallMs >= 35.0) issues.Add(string.Format("이동 중 최대 {0:F1}ms 패킷 정지", res.WorstStallMs));
                osb.Append(string.Join(", ", issues.ToArray()));
                osb.Append("가 기록되었습니다. USB 포트·무선 간섭 또는 스위치 상태를 점검해 보세요.");
            }
            else if (res.LagLevel == 1 || res.SensorLevel == 1 || res.ClickLevel == 1)
            {
                osb.Append("[경미한 참고] 대형 끊김/버스트는 없으나 간헐적 지연 또는 단발 이벤트가 기록되었습니다. 상세 이벤트 탭을 참고하세요.");
            }
            else
            {
                osb.Append("[정상] 설정 폴링레이트 기준으로 패킷 간격, 지터, 이동 연속성, 클릭 채터링이 모두 정상 범위입니다.");
            }
            if (res.CoalescingDetected)
            {
                osb.Append(" (참고: Win11 백그라운드 ~8ms 입력 병합 감지로 실효 주기가 ~125Hz로 기록됨)");
            }
            else if (res.OsCoalesceSpikeCount > 0)
            {
                osb.Append(string.Format(" (참고: OS 패킷 합산 {0}회 감지 — 4K/8K Raw Input 환경에서 흔히 발생하며 USBPcap 모드로 교차 확인 권장)", res.OsCoalesceSpikeCount));
            }
            res.OverallSummary = osb.ToString();
            res.FullReportText = BuildReportText(res);
            return res;
        }

        private static string BuildReportText(AnalysisResult r)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("========================================================================");
            sb.AppendLine("       [마우스 패킷·폴링 자가 점검 리포트 - MouseAnalyzer Pro v6.1]");
            sb.AppendLine("========================================================================");
            sb.AppendLine("* 본 리포트는 PC 수신 패킷 기반 자가 참고용입니다.");
            sb.AppendLine("  (물리 절대 인풋렉, 물리 클릭 씹힘, 갠트리 없는 센서 축 정확도는 S/W 측정 불가)");
            sb.AppendLine("------------------------------------------------------------------------");
            sb.AppendLine(string.Format("- 분석 파일       : {0}", r.FileName));
            sb.AppendLine(string.Format("- 수집 모드       : {0}", r.CaptureMode));
            if (!string.IsNullOrEmpty(r.GameNote))
                sb.AppendLine(string.Format("- 테스트 환경 메모: {0}", r.GameNote));
            sb.AppendLine(string.Format("- 측정 시간       : {0:F2}초 ({1:F2}분)", r.DurationSec, r.DurationSec / 60.0));
            sb.AppendLine(string.Format("- 총 수집 패킷    : {0:N0}개 (활성 이동 구간: {1:N0}개)", r.TotalPackets, r.ActivePackets));
            sb.AppendLine(string.Format("- 설정 폴링레이트 : {0} Hz (목표 패킷 간격: {1:F3} ms)", r.TargetHz, r.TargetDtMs));
            sb.AppendLine(string.Format("- 종합 요약       : {0}", r.OverallSummary));
            sb.AppendLine();

            sb.AppendLine("[1. 실측 폴링레이트 및 패킷 간격 분포 (타임스탬프 1us 해상도)]");
            sb.AppendLine(string.Format("  - 실효 폴링레이트 (중앙값 기준) : 약 {0:F1} Hz (P50 = {1:F3} ms)", r.EffectiveHz, r.P50DtMs));
            sb.AppendLine(string.Format("  - 패킷 간격 분포                : 평균 {0:F3}ms | P95 {1:F3}ms | P99 {2:F3}ms | P99.9 {3:F3}ms",
                r.MeanDtMs, r.P95DtMs, r.P99DtMs, r.P999DtMs));
            sb.AppendLine(string.Format("  - 목표 주기 적합률              : 정상 {0:F1}% | 미세 지연 {1:F1}% | 심각 이탈 {2:F1}%",
                r.InTargetPct, r.MildDelayPct, r.SevereDelayPct));
            if (r.CoalescingDetected)
                sb.AppendLine("  * [참고] 목표 대비 실효 간격이 ~8ms(125Hz)로 측정됨 (Win11 백그라운드 입력 병합)");
            sb.AppendLine();

            sb.AppendLine("[2. 패킷 간격(Δt) 지터 및 전송 균일도]");
            sb.AppendLine("  * 물리 절대 인풋렉(LDAT/오실로스코프)이 아닌 PC 수신 패킷 간격 변동폭 지표입니다.");
            sb.AppendLine(string.Format("  - 패킷 간격 지터 (Jitter)       : 평균 {0:F3}ms | 중앙값 {1:F3}ms | P99 {2:F3}ms",
                r.MeanJitterMs, r.P50JitterMs, r.P99JitterMs));
            sb.AppendLine(string.Format("  - 이동 중 최악 정지 (Max Stall) : {0:F2} ms", r.WorstStallMs));
            sb.AppendLine(string.Format("  - 전송 균일도 등급              : {0}", r.LagGrade));
            sb.AppendLine();

            sb.AppendLine("[3. 이동 중 끊김(Stall) / 버스트 / OS 패킷 합산(참고)]");
            sb.AppendLine(string.Format("  - 이동 중 끊김 (Stall >= {0:F0}ms) : {1}회", r.StallThresholdMs, r.StallCount));
            sb.AppendLine(string.Format("  - 끊김 직후 패킷 몰아치기(Burst): {0}회", r.StallBurstCount));
            sb.AppendLine(string.Format("  - 사격 중(left=1) 50ms+ 정지    : {0}회", r.SprayFreezeCount));
            sb.AppendLine(string.Format("  - OS/전송 패킷 합산 (동일방향)  : {0}회 (Raw Input 4K/8K 병합 참고, 결함 아님)", r.OsCoalesceSpikeCount));
            sb.AppendLine(string.Format("  - 방향 이탈 급변 / 축 급반전    : X {0}회 / Y {1}회 / 반전 {2}회 (참고)", r.XSpikeCount, r.YSpikeCount, r.SignFlipCount));
            sb.AppendLine(string.Format("  - 정지 직후 급변 / (0,0) 드롭   : 정지후 {0}회 / 드롭 {1}회", r.WakeJumpCount, r.ZeroDropCount));
            sb.AppendLine();

            sb.AppendLine("[4. 클릭 채터링(더블클릭) 및 버튼 상태 (참고)]");
            sb.AppendLine("  * 스위치 자체가 신호를 보내지 않는 '물리 클릭 씹힘'은 S/W로 감지할 수 없습니다.");
            sb.AppendLine(string.Format("  - 총 클릭 수 (좌/우/휠)         : 좌 {0}회 / 우 {1}회 / 휠 {2}회 (스크롤 {3}회)",
                r.LeftClicks, r.RightClicks, r.MiddleClicks, r.WheelEvents));
            if (r.MinLeftHoldMs > 0)
                sb.AppendLine(string.Format("  - 좌클릭 유지시간 (최소/중앙)   : {0:F1} ms / {1:F1} ms", r.MinLeftHoldMs, r.MedLeftHoldMs));
            if (r.MinRightHoldMs > 0)
                sb.AppendLine(string.Format("  - 우클릭 유지시간 (최소/중앙)   : {0:F1} ms / {1:F1} ms", r.MinRightHoldMs, r.MedRightHoldMs));
            sb.AppendLine(string.Format("  - 채터링 / 초단기 더블클릭 의심 : {0}회 (UP->DOWN <35ms 또는 유지 <15ms)", r.ClickChatterCount));
            sb.AppendLine(string.Format("  - 버튼 상태 불일치 (중복UP/DOWN): {0}회", r.ClickStateErrCount));
            sb.AppendLine(string.Format("  - 휠 스크롤 중 미들클릭 오입력  : {0}회", r.WheelMidBugCount));
            sb.AppendLine();

            if (r.Anomalies.Count > 0)
            {
                sb.AppendLine(string.Format("[5. 주요 감지 이벤트 상세 목록 (전체 {0}건 중 상위 40건)]", r.Anomalies.Count));
                int limit = Math.Min(40, r.Anomalies.Count);
                for (int i = 0; i < limit; i++)
                {
                    AnomalyEvent a = r.Anomalies[i];
                    sb.AppendLine(string.Format("  {0,8:F2}s | [{1}] {2,-16} | {3,-18} | {4}",
                        a.TimeSec, a.Severity, a.Category, a.ValueText, a.Detail));
                }
            }
            else
            {
                sb.AppendLine("[5. 감지 이벤트 목록] 특이 이벤트 없음.");
            }
            sb.AppendLine("========================================================================");
            return sb.ToString();
        }
    }

    // ==========================================================
    // [모듈 4] 고해상도 다크모드 분석 차트 패널 (GDI+ 직접 렌더링 / PNG 내보내기)
    // ==========================================================
    public class ChartCanvasPanel : Panel
    {
        private AnalysisResult _result;

        public ChartCanvasPanel()
        {
            this.DoubleBuffered = true;
            this.BackColor = Color.FromArgb(22, 25, 32);
            this.Resize += delegate { this.Invalidate(); };
        }

        public void SetResult(AnalysisResult result)
        {
            _result = result;
            this.Invalidate();
        }

        public Bitmap RenderToBitmap(int width, int height)
        {
            Bitmap bmp = new Bitmap(width, height);
            using (Graphics g = Graphics.FromImage(bmp))
            {
                RenderAll(g, width, height);
            }
            return bmp;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            RenderAll(e.Graphics, this.ClientSize.Width, this.ClientSize.Height);
        }

        private void RenderAll(Graphics g, int w, int h)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.FromArgb(22, 25, 32));

            if (_result == null || _result.ChartT.Count < 2)
            {
                using (Font f = new Font("Malgun Gothic", 12, FontStyle.Regular))
                using (SolidBrush br = new SolidBrush(Color.FromArgb(140, 150, 165)))
                {
                    StringFormat sf = new StringFormat();
                    sf.Alignment = StringAlignment.Center;
                    sf.LineAlignment = StringAlignment.Center;
                    g.DrawString("측정을 완료하거나 기존 CSV 파일을 불러오면 진단 그래프가 여기에 표시됩니다.", f, br, new RectangleF(0, 0, w, h), sf);
                }
                return;
            }

            int pad = 14;
            int gap = 12;
            int panelH = (h - pad * 2 - gap * 2) / 3;
            if (panelH < 80) panelH = 80;

            Rectangle r1 = new Rectangle(pad, pad, w - pad * 2, panelH);
            Rectangle r2 = new Rectangle(pad, pad + panelH + gap, w - pad * 2, panelH);
            int halfW = (w - pad * 2 - gap) / 2;
            Rectangle r3Left = new Rectangle(pad, pad + (panelH + gap) * 2, halfW, panelH);
            Rectangle r3Right = new Rectangle(pad + halfW + gap, pad + (panelH + gap) * 2, w - pad * 2 - halfW - gap, panelH);

            DrawRawMovementChart(g, r1);
            DrawIntervalChart(g, r2);
            DrawHistogramChart(g, r3Left);
            DrawAnomalyBarChart(g, r3Right);
        }

        private void DrawChartFrame(Graphics g, Rectangle rect, string title, out Rectangle plot)
        {
            using (SolidBrush bg = new SolidBrush(Color.FromArgb(30, 35, 46)))
            using (Pen border = new Pen(Color.FromArgb(52, 60, 78), 1f))
            {
                g.FillRectangle(bg, rect);
                g.DrawRectangle(border, rect);
            }
            using (Font tf = new Font("Malgun Gothic", 9.5f, FontStyle.Bold))
            using (SolidBrush tb = new SolidBrush(Color.FromArgb(230, 237, 243)))
            {
                g.DrawString(title, tf, tb, rect.X + 10, rect.Y + 6);
            }
            plot = new Rectangle(rect.X + 52, rect.Y + 28, Math.Max(40, rect.Width - 66), Math.Max(30, rect.Height - 46));
            using (Pen grid = new Pen(Color.FromArgb(44, 51, 66), 1f))
            {
                g.DrawRectangle(grid, plot);
                for (int i = 1; i <= 3; i++)
                {
                    int gy = plot.Y + (plot.Height * i) / 4;
                    g.DrawLine(grid, plot.X, gy, plot.Right, gy);
                }
            }
        }

        private void DrawRawMovementChart(Graphics g, Rectangle rect)
        {
            Rectangle plot;
            string title = string.Format("1. X / Y 이동량 시계열 (총 {0:F1}초 | 파랑=X축, 주황=Y축, 빨간선=심각 이상 지점)", _result.DurationSec);
            DrawChartFrame(g, rect, title, out plot);

            int maxAbs = 20;
            for (int i = 0; i < _result.ChartX.Count; i++)
            {
                int ax = Math.Abs(_result.ChartX[i]);
                int ay = Math.Abs(_result.ChartY[i]);
                if (ax > maxAbs) maxAbs = ax;
                if (ay > maxAbs) maxAbs = ay;
            }
            double tMax = Math.Max(0.1, _result.DurationSec);

            // Highlight severe anomaly timestamps
            using (Pen anomPen = new Pen(Color.FromArgb(95, 248, 81, 73), 1.5f))
            {
                for (int i = 0; i < _result.Anomalies.Count; i++)
                {
                    if (_result.Anomalies[i].Severity == "심각")
                    {
                        float ax = plot.X + (float)(_result.Anomalies[i].TimeSec / tMax) * plot.Width;
                        g.DrawLine(anomPen, ax, plot.Y, ax, plot.Bottom);
                    }
                }
            }

            PointF[] ptsX = new PointF[_result.ChartT.Count];
            PointF[] ptsY = new PointF[_result.ChartT.Count];
            float midY = plot.Y + plot.Height * 0.5f;
            float scaleY = (plot.Height * 0.46f) / maxAbs;

            for (int i = 0; i < _result.ChartT.Count; i++)
            {
                float px = plot.X + (float)(_result.ChartT[i] / tMax) * plot.Width;
                ptsX[i] = new PointF(px, midY - _result.ChartX[i] * scaleY);
                ptsY[i] = new PointF(px, midY - _result.ChartY[i] * scaleY);
            }

            using (Pen penX = new Pen(Color.FromArgb(200, 88, 166, 255), 1.1f))
            using (Pen penY = new Pen(Color.FromArgb(215, 255, 166, 87), 1.1f))
            using (Pen zeroPen = new Pen(Color.FromArgb(90, 150, 160, 180), 1f))
            {
                g.DrawLine(zeroPen, plot.X, midY, plot.Right, midY);
                g.DrawLines(penX, ptsX);
                g.DrawLines(penY, ptsY);
            }

            using (Font af = new Font("Consolas", 8f))
            using (SolidBrush ab = new SolidBrush(Color.FromArgb(160, 172, 190)))
            {
                g.DrawString("+" + maxAbs, af, ab, rect.X + 4, plot.Y - 4);
                g.DrawString("0", af, ab, rect.X + 26, midY - 6);
                g.DrawString("-" + maxAbs, af, ab, rect.X + 4, plot.Bottom - 10);
                g.DrawString("0s", af, ab, plot.X, plot.Bottom + 2);
                g.DrawString(string.Format("{0:F0}s", tMax), af, ab, plot.Right - 32, plot.Bottom + 2);
            }
        }

        private void DrawIntervalChart(Graphics g, Rectangle rect)
        {
            Rectangle plot;
            string title = string.Format("2. 패킷 간격(dt) 및 끊김 추이 (목표 {0:F2}ms=초록선 | 스톨 기준 {1:F0}ms=빨간 점선 | 상한 250ms)",
                _result.TargetDtMs, _result.StallThresholdMs);
            DrawChartFrame(g, rect, title, out plot);

            double maxDt = Math.Max(30.0, _result.StallThresholdMs * 2.0);
            for (int i = 0; i < _result.ChartDt.Count; i++)
            {
                if (_result.ChartDt[i] > maxDt) maxDt = _result.ChartDt[i];
            }
            if (maxDt > 250.0) maxDt = 250.0;
            double tMax = Math.Max(0.1, _result.DurationSec);

            PointF[] pts = new PointF[_result.ChartT.Count];
            for (int i = 0; i < _result.ChartT.Count; i++)
            {
                float px = plot.X + (float)(_result.ChartT[i] / tMax) * plot.Width;
                double v = Math.Min(_result.ChartDt[i], maxDt);
                float py = plot.Bottom - (float)(v / maxDt) * plot.Height;
                pts[i] = new PointF(px, py);
            }

            using (Pen dtPen = new Pen(Color.FromArgb(190, 110, 180, 255), 1.0f))
            {
                g.DrawLines(dtPen, pts);
            }

            // Target dt line & Stall threshold line
            float targetY = plot.Bottom - (float)(Math.Min(_result.TargetDtMs, maxDt) / maxDt) * plot.Height;
            float stallY = plot.Bottom - (float)(Math.Min(_result.StallThresholdMs, maxDt) / maxDt) * plot.Height;
            using (Pen tPen = new Pen(Color.FromArgb(200, 63, 185, 80), 1.3f))
            using (Pen sPen = new Pen(Color.FromArgb(200, 248, 81, 73), 1.2f))
            {
                tPen.DashStyle = DashStyle.Dash;
                sPen.DashStyle = DashStyle.Dot;
                g.DrawLine(tPen, plot.X, targetY, plot.Right, targetY);
                g.DrawLine(sPen, plot.X, stallY, plot.Right, stallY);
            }

            // Red dots on stalls
            using (SolidBrush dotBr = new SolidBrush(Color.FromArgb(230, 248, 81, 73)))
            {
                for (int i = 0; i < _result.ChartDt.Count; i++)
                {
                    if (_result.ChartDt[i] >= _result.StallThresholdMs)
                    {
                        g.FillEllipse(dotBr, pts[i].X - 2.5f, pts[i].Y - 2.5f, 5f, 5f);
                    }
                }
            }

            using (Font af = new Font("Consolas", 8f))
            using (SolidBrush ab = new SolidBrush(Color.FromArgb(160, 172, 190)))
            {
                g.DrawString(string.Format("{0:F0}ms", maxDt), af, ab, rect.X + 4, plot.Y - 4);
                g.DrawString(string.Format("{0:F0}ms", maxDt * 0.5), af, ab, rect.X + 4, plot.Y + plot.Height * 0.5f - 6);
                g.DrawString("0ms", af, ab, rect.X + 14, plot.Bottom - 10);
                g.DrawString("0s", af, ab, plot.X, plot.Bottom + 2);
                g.DrawString(string.Format("{0:F0}s", tMax), af, ab, plot.Right - 32, plot.Bottom + 2);
            }
        }

        private void DrawHistogramChart(Graphics g, Rectangle rect)
        {
            Rectangle plot;
            string title = string.Format("3. 패킷 간격 분포 (0 ~ {0:F0}ms | 실효 ~{1:F0}Hz, P50={2:F2}ms)",
                _result.HistMaxMs, _result.EffectiveHz, _result.P50DtMs);
            DrawChartFrame(g, rect, title, out plot);

            int maxCnt = 1;
            for (int i = 0; i < _result.HistCounts.Length; i++)
                if (_result.HistCounts[i] > maxCnt) maxCnt = _result.HistCounts[i];

            float barW = (float)plot.Width / _result.HistCounts.Length;
            using (SolidBrush barBr = new SolidBrush(Color.FromArgb(200, 88, 166, 255)))
            using (SolidBrush warnBr = new SolidBrush(Color.FromArgb(210, 248, 81, 73)))
            {
                for (int i = 0; i < _result.HistCounts.Length; i++)
                {
                    if (_result.HistCounts[i] == 0) continue;
                    float bh = ((float)_result.HistCounts[i] / maxCnt) * (plot.Height - 4);
                    float bx = plot.X + i * barW;
                    double ms = ((i + 0.5) / _result.HistCounts.Length) * _result.HistMaxMs;
                    SolidBrush useBr = (ms >= _result.StallThresholdMs) ? warnBr : barBr;
                    g.FillRectangle(useBr, bx + 1, plot.Bottom - bh, Math.Max(1.5f, barW - 2), bh);
                }
            }

            // Target Hz marker
            if (_result.TargetDtMs <= _result.HistMaxMs)
            {
                float tx = plot.X + (float)(_result.TargetDtMs / _result.HistMaxMs) * plot.Width;
                using (Pen tp = new Pen(Color.FromArgb(220, 63, 185, 80), 1.5f))
                {
                    tp.DashStyle = DashStyle.Dash;
                    g.DrawLine(tp, tx, plot.Y, tx, plot.Bottom);
                }
            }

            using (Font af = new Font("Consolas", 8f))
            using (SolidBrush ab = new SolidBrush(Color.FromArgb(160, 172, 190)))
            {
                g.DrawString("0ms", af, ab, plot.X, plot.Bottom + 2);
                g.DrawString(string.Format("{0:F1}ms", _result.HistMaxMs * 0.5), af, ab, plot.X + plot.Width * 0.5f - 16, plot.Bottom + 2);
                g.DrawString(string.Format("{0:F0}ms+", _result.HistMaxMs), af, ab, plot.Right - 36, plot.Bottom + 2);
            }
        }

        private void DrawAnomalyBarChart(Graphics g, Rectangle rect)
        {
            Rectangle plot;
            DrawChartFrame(g, rect, "4. 주요 이상 항목별 검출 건수 요약", out plot);

            string[] labels = new string[] { "끊김(Stall)", "버스트", "사격정지", "OS합산", "급변/반전", "채터링/버튼" };
            int[] values = new int[] {
                _result.StallCount,
                _result.StallBurstCount,
                _result.SprayFreezeCount,
                _result.OsCoalesceSpikeCount,
                _result.XSpikeCount + _result.YSpikeCount + _result.SignFlipCount,
                _result.ClickStateErrCount + _result.ClickChatterCount + _result.WheelMidBugCount
            };
            Color[] colors = new Color[] {
                Color.FromArgb(210, 153, 34),
                Color.FromArgb(248, 81, 73),
                Color.FromArgb(188, 140, 255),
                Color.FromArgb(255, 123, 114),
                Color.FromArgb(248, 81, 73),
                Color.FromArgb(88, 166, 255)
            };

            int maxVal = 5;
            for (int i = 0; i < values.Length; i++) if (values[i] > maxVal) maxVal = values[i];

            float slotW = (float)plot.Width / labels.Length;
            using (Font lf = new Font("Malgun Gothic", 7.8f))
            using (Font vf = new Font("Consolas", 8.5f, FontStyle.Bold))
            using (SolidBrush tb = new SolidBrush(Color.FromArgb(210, 220, 232)))
            {
                StringFormat sf = new StringFormat();
                sf.Alignment = StringAlignment.Center;
                for (int i = 0; i < labels.Length; i++)
                {
                    float bw = Math.Max(14f, slotW * 0.52f);
                    float bx = plot.X + i * slotW + (slotW - bw) * 0.5f;
                    float bh = values[i] > 0 ? Math.Max(4f, ((float)values[i] / maxVal) * (plot.Height - 20)) : 2f;
                    using (SolidBrush b = new SolidBrush(values[i] > 0 ? colors[i] : Color.FromArgb(65, 74, 92)))
                    {
                        g.FillRectangle(b, bx, plot.Bottom - bh, bw, bh);
                    }
                    g.DrawString(values[i].ToString(), vf, tb, bx + bw * 0.5f, plot.Bottom - bh - 15, sf);
                    g.DrawString(labels[i], lf, tb, bx + bw * 0.5f, plot.Bottom + 2, sf);
                }
            }
        }
    }



    // ==========================================================
    // [모듈 5~6] USB 허브 트리 탐색 + Windows HID 디코더 + USBPcap 커널 직접 캡처 엔진
    // ==========================================================
    public class HidMouseProfile
    {
        public ushort VendorId;
        public ushort ProductId;
        public string ProductName;
        public IntPtr PreparsedData;
        public ushort InputReportByteLength;
        public bool UsesReportId;
        public bool HasNoReportId;
        public List<byte> MouseReportIds = new List<byte>();
        public int XBitSize = 16;
        public bool XIsSigned = true;
        public int YBitSize = 16;
        public bool YIsSigned = true;
        public int WheelBitSize = 8;
        public bool WheelIsSigned = true;
        public ushort XLinkCollection = 0;
        public ushort YLinkCollection = 0;
        public ushort WheelLinkCollection = 0;
        public byte[] WorkBuf;
        public ushort[] UsageBuf = new ushort[32];

        public void Dispose()
        {
            if (PreparsedData != IntPtr.Zero)
            {
                try { NativeMethods.HidD_FreePreparsedData(PreparsedData); } catch { }
                PreparsedData = IntPtr.Zero;
            }
        }
    }

    public class UsbMouseSource
    {
        public bool IsUsbDirect;
        public string DisplayName;
        public string UsbPcapPath;
        public string HubPath;
        public uint PortIndex;
        public uint DeviceAddress;
        public ushort VendorId;
        public ushort ProductId;
        public string ProductName;
        public List<byte> PrimaryMouseEndpoints = new List<byte>();
        public List<byte> MouseEndpoints = new List<byte>();
        public List<HidMouseProfile> HidProfiles = new List<HidMouseProfile>();
        public bool IsKeyboardComposite = false;

        public override string ToString()
        {
            return DisplayName;
        }
    }

    public delegate void UsbMouseSampleHandler(long timestampUs, int dx, int dy, int left, int right, int middle, string btnEv, int wheel);

    public static class UsbPcapDiscovery
    {
        private static List<HidMouseProfile> _activeProfiles = new List<HidMouseProfile>();

        public static void ReleaseProfiles()
        {
            for (int i = 0; i < _activeProfiles.Count; i++)
                _activeProfiles[i].Dispose();
            _activeProfiles.Clear();
        }

        private static List<HidMouseProfile> EnumerateWindowsHidMice()
        {
            ReleaseProfiles();
            List<HidMouseProfile> list = new List<HidMouseProfile>();

            Guid hidGuid;
            NativeMethods.HidD_GetHidGuid(out hidGuid);
            IntPtr devInfo = NativeMethods.SetupDiGetClassDevsW(
                ref hidGuid, null, IntPtr.Zero,
                NativeMethods.DIGCF_PRESENT | NativeMethods.DIGCF_DEVICEINTERFACE);

            if (devInfo == IntPtr.Zero || devInfo == NativeMethods.INVALID_HANDLE_VALUE)
                return list;

            IntPtr detailBuf = Marshal.AllocHGlobal(1024);
            IntPtr strBuf = Marshal.AllocHGlobal(512);
            try
            {
                NativeMethods.SP_DEVICE_INTERFACE_DATA ifData = new NativeMethods.SP_DEVICE_INTERFACE_DATA();
                ifData.cbSize = (uint)Marshal.SizeOf(typeof(NativeMethods.SP_DEVICE_INTERFACE_DATA));

                uint idx = 0;
                while (NativeMethods.SetupDiEnumDeviceInterfaces(devInfo, IntPtr.Zero, ref hidGuid, idx, ref ifData))
                {
                    idx++;
                    Marshal.WriteInt32(detailBuf, 0, IntPtr.Size == 8 ? 8 : 6);
                    uint reqSize;
                    if (!NativeMethods.SetupDiGetDeviceInterfaceDetailW(devInfo, ref ifData, detailBuf, 1024, out reqSize, IntPtr.Zero))
                        continue;

                    string devPath = Marshal.PtrToStringUni(new IntPtr(detailBuf.ToInt64() + 4));
                    if (string.IsNullOrEmpty(devPath)) continue;

                    IntPtr h = NativeMethods.CreateFileW(
                        devPath, 0,
                        NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE,
                        IntPtr.Zero, NativeMethods.OPEN_EXISTING, 0, IntPtr.Zero);

                    if (h == IntPtr.Zero || h == NativeMethods.INVALID_HANDLE_VALUE)
                        continue;

                    try
                    {
                        IntPtr ppd;
                        if (!NativeMethods.HidD_GetPreparsedData(h, out ppd) || ppd == IntPtr.Zero)
                            continue;

                        byte[] caps64 = new byte[64];
                        uint st = NativeMethods.HidP_GetCaps(ppd, caps64);
                        if (st != NativeMethods.HIDP_STATUS_SUCCESS)
                        {
                            NativeMethods.HidD_FreePreparsedData(ppd);
                            continue;
                        }

                        ushort usage = BitConverter.ToUInt16(caps64, 0);
                        ushort usagePage = BitConverter.ToUInt16(caps64, 2);
                        ushort inReportLen = BitConverter.ToUInt16(caps64, 4);
                        ushort numValCaps = BitConverter.ToUInt16(caps64, 48);

                        if (usagePage != 0x01 || (usage != 0x02 && usage != 0x01) || inReportLen < 3 || inReportLen > 1024)
                        {
                            NativeMethods.HidD_FreePreparsedData(ppd);
                            continue;
                        }

                        NativeMethods.HIDD_ATTRIBUTES attrs = new NativeMethods.HIDD_ATTRIBUTES();
                        attrs.Size = (uint)Marshal.SizeOf(typeof(NativeMethods.HIDD_ATTRIBUTES));
                        if (!NativeMethods.HidD_GetAttributes(h, ref attrs))
                        {
                            NativeMethods.HidD_FreePreparsedData(ppd);
                            continue;
                        }

                        string prodName = "";
                        if (NativeMethods.HidD_GetProductString(h, strBuf, 512))
                        {
                            prodName = (Marshal.PtrToStringUni(strBuf) ?? "").Trim();
                        }

                        HidMouseProfile prof = new HidMouseProfile();
                        prof.VendorId = attrs.VendorID;
                        prof.ProductId = attrs.ProductID;
                        prof.ProductName = prodName;
                        prof.PreparsedData = ppd;
                        prof.InputReportByteLength = inReportLen;
                        prof.WorkBuf = new byte[inReportLen];

                        if (numValCaps > 0 && numValCaps <= 256)
                        {
                            ushort vcLen = numValCaps;
                            byte[] vcBuf = new byte[72 * numValCaps];
                            if (NativeMethods.HidP_GetValueCaps(0, vcBuf, ref vcLen, ppd) == NativeMethods.HIDP_STATUS_SUCCESS)
                            {
                                for (int vi = 0; vi < vcLen; vi++)
                                {
                                    int o = vi * 72;
                                    ushort vp = BitConverter.ToUInt16(vcBuf, o + 0);
                                    byte rid = vcBuf[o + 2];
                                    ushort linkCol = BitConverter.ToUInt16(vcBuf, o + 6);
                                    byte isRange = vcBuf[o + 12];
                                    ushort bitSize = BitConverter.ToUInt16(vcBuf, o + 18);
                                    int logMin = BitConverter.ToInt32(vcBuf, o + 40);
                                    ushort uMin = BitConverter.ToUInt16(vcBuf, o + 56);
                                    ushort uMax = BitConverter.ToUInt16(vcBuf, o + 58);

                                    if (rid != 0) prof.UsesReportId = true;
                                    if (vp == 0x01)
                                    {
                                        bool hasX = (isRange != 0) ? (uMin <= 0x30 && uMax >= 0x30) : (uMin == 0x30);
                                        bool hasY = (isRange != 0) ? (uMin <= 0x31 && uMax >= 0x31) : (uMin == 0x31);
                                        bool hasW = (isRange != 0) ? (uMin <= 0x38 && uMax >= 0x38) : (uMin == 0x38);
                                        if (hasX && bitSize > 0 && bitSize <= 32)
                                        {
                                            prof.XBitSize = bitSize;
                                            prof.XIsSigned = (logMin < 0);
                                            prof.XLinkCollection = linkCol;
                                        }
                                        if (hasY && bitSize > 0 && bitSize <= 32)
                                        {
                                            prof.YBitSize = bitSize;
                                            prof.YIsSigned = (logMin < 0);
                                            prof.YLinkCollection = linkCol;
                                        }
                                        if (hasW && bitSize > 0 && bitSize <= 32)
                                        {
                                            prof.WheelBitSize = bitSize;
                                            prof.WheelIsSigned = (logMin < 0);
                                            prof.WheelLinkCollection = linkCol;
                                        }
                                        if (hasX || hasY)
                                        {
                                            if (rid == 0) prof.HasNoReportId = true;
                                            else if (!prof.MouseReportIds.Contains(rid)) prof.MouseReportIds.Add(rid);
                                        }
                                    }
                                }
                            }
                        }

                        if (usage == 0x01 && !prof.HasNoReportId && prof.MouseReportIds.Count == 0)
                        {
                            prof.Dispose();
                            continue;
                        }

                        list.Add(prof);
                        _activeProfiles.Add(prof);
                    }
                    finally
                    {
                        NativeMethods.CloseHandle(h);
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(detailBuf);
                Marshal.FreeHGlobal(strBuf);
                NativeMethods.SetupDiDestroyDeviceInfoList(devInfo);
            }

            return list;
        }

        private static string NormalizeWinPath(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            raw = raw.Trim('\0', ' ');
            if (raw.StartsWith("\\??\\")) return "\\\\.\\" + raw.Substring(4);
            if (raw.StartsWith("\\\\?\\") || raw.StartsWith("\\\\.\\")) return raw;
            return "\\\\.\\" + raw;
        }

        private static string ReadUsbStringDescriptor(IntPtr hHub, uint portIndex, byte strIdx)
        {
            if (strIdx == 0) return "";
            const int BUF_LEN = 268;
            IntPtr buf = Marshal.AllocHGlobal(BUF_LEN);
            try
            {
                byte[] zero = new byte[BUF_LEN];
                Marshal.Copy(zero, 0, buf, BUF_LEN);
                Marshal.WriteInt32(buf, 0, (int)portIndex);
                Marshal.WriteByte(buf, 4, 0x80);
                Marshal.WriteByte(buf, 5, 0x06);
                Marshal.WriteInt16(buf, 6, (short)(0x0300 | strIdx));
                Marshal.WriteInt16(buf, 8, 0x0409);
                Marshal.WriteInt16(buf, 10, 255);

                uint returned;
                if (!NativeMethods.DeviceIoControl(hHub, NativeMethods.IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION,
                    buf, BUF_LEN, buf, BUF_LEN, out returned, IntPtr.Zero))
                    return "";

                if (returned < 14) return "";
                byte bLen = Marshal.ReadByte(buf, 12);
                byte bType = Marshal.ReadByte(buf, 13);
                if (bType != 0x03 || bLen < 4 || 12 + bLen > returned) return "";
                int charCount = (bLen - 2) / 2;
                if (charCount <= 0) return "";
                return (Marshal.PtrToStringUni(new IntPtr(buf.ToInt64() + 14), charCount) ?? "").Trim('\0', ' ');
            }
            catch
            {
                return "";
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        private static bool InspectUsbConfigForMouse(IntPtr hHub, uint portIndex, out List<byte> mouseEps, out List<byte> hidEps, out bool hasKeyboardProto)
        {
            mouseEps = new List<byte>();
            hidEps = new List<byte>();
            hasKeyboardProto = false;
            const int BUF_LEN = 4096;
            IntPtr buf = Marshal.AllocHGlobal(BUF_LEN);
            try
            {
                byte[] zero = new byte[BUF_LEN];
                Marshal.Copy(zero, 0, buf, BUF_LEN);
                Marshal.WriteInt32(buf, 0, (int)portIndex);
                Marshal.WriteByte(buf, 4, 0x80);
                Marshal.WriteByte(buf, 5, 0x06);
                Marshal.WriteInt16(buf, 6, 0x0200);
                Marshal.WriteInt16(buf, 8, 0);
                Marshal.WriteInt16(buf, 10, (short)(BUF_LEN - 12));

                uint returned;
                if (!NativeMethods.DeviceIoControl(hHub, NativeMethods.IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION,
                    buf, BUF_LEN, buf, BUF_LEN, out returned, IntPtr.Zero))
                    return false;

                if (returned < 21) return false;
                byte[] raw = new byte[returned];
                Marshal.Copy(buf, raw, 0, (int)returned);

                int pos = 12;
                int end = (int)returned;
                bool inHid = false;
                bool inMouseProto = false;

                while (pos + 2 <= end)
                {
                    int bLen = raw[pos];
                    byte bType = raw[pos + 1];
                    if (bLen < 2 || pos + bLen > end) break;

                    if (bType == 0x04 && bLen >= 9)
                    {
                        byte ifaceClass = raw[pos + 5];
                        byte ifaceProto = raw[pos + 7];
                        inHid = (ifaceClass == 0x03);
                        inMouseProto = (ifaceClass == 0x03 && ifaceProto == 0x02);
                        if (ifaceClass == 0x03 && ifaceProto == 0x01) hasKeyboardProto = true;
                    }
                    else if (bType == 0x05 && bLen >= 7)
                    {
                        byte epAddr = raw[pos + 2];
                        byte epAttr = raw[pos + 3];
                        bool isInterruptIn = ((epAddr & 0x80) != 0) && ((epAttr & 0x03) == 0x03);
                        if (isInterruptIn && inHid)
                        {
                            if (!hidEps.Contains(epAddr)) hidEps.Add(epAddr);
                            if (inMouseProto && !mouseEps.Contains(epAddr)) mouseEps.Add(epAddr);
                        }
                    }
                    pos += bLen;
                }
                return mouseEps.Count > 0 || hidEps.Count > 0;
            }
            catch
            {
                return false;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        private static void ScanHubRecursive(string hubPath, string usbPcapPath, int depth, List<HidMouseProfile> allHidMice, List<UsbMouseSource> outSources)
        {
            if (depth > 8 || string.IsNullOrEmpty(hubPath)) return;

            IntPtr hHub = NativeMethods.CreateFileW(
                hubPath, NativeMethods.GENERIC_WRITE,
                NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE,
                IntPtr.Zero, NativeMethods.OPEN_EXISTING, 0, IntPtr.Zero);

            if (hHub == IntPtr.Zero || hHub == NativeMethods.INVALID_HANDLE_VALUE)
                return;

            IntPtr nodeBuf = Marshal.AllocHGlobal(76);
            IntPtr connBuf = Marshal.AllocHGlobal(35);
            IntPtr nameBuf = Marshal.AllocHGlobal(8192);
            try
            {
                byte[] z76 = new byte[76];
                Marshal.Copy(z76, 0, nodeBuf, 76);
                uint ret;
                if (!NativeMethods.DeviceIoControl(hHub, NativeMethods.IOCTL_USB_GET_NODE_INFORMATION,
                    nodeBuf, 76, nodeBuf, 76, out ret, IntPtr.Zero))
                    return;

                byte numPorts = Marshal.ReadByte(nodeBuf, 6);
                if (numPorts == 0) return;

                byte[] z35 = new byte[35];
                for (uint port = 1; port <= numPorts; port++)
                {
                    Marshal.Copy(z35, 0, connBuf, 35);
                    Marshal.WriteInt32(connBuf, 0, (int)port);

                    if (!NativeMethods.DeviceIoControl(hHub, NativeMethods.IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX,
                        connBuf, 35, connBuf, 35, out ret, IntPtr.Zero))
                        continue;

                    int connStatus = Marshal.ReadInt32(connBuf, 31);
                    if (connStatus != 1) continue;

                    byte isHub = Marshal.ReadByte(connBuf, 24);
                    if (isHub != 0)
                    {
                        byte[] z16 = new byte[16];
                        Marshal.Copy(z16, 0, nameBuf, 16);
                        Marshal.WriteInt32(nameBuf, 0, (int)port);
                        if (NativeMethods.DeviceIoControl(hHub, NativeMethods.IOCTL_USB_GET_NODE_CONNECTION_NAME,
                            nameBuf, 8192, nameBuf, 8192, out ret, IntPtr.Zero) && ret >= 10)
                        {
                            string subHub = Marshal.PtrToStringUni(new IntPtr(nameBuf.ToInt64() + 8));
                            if (!string.IsNullOrEmpty(subHub))
                            {
                                ScanHubRecursive(NormalizeWinPath(subHub), usbPcapPath, depth + 1, allHidMice, outSources);
                            }
                        }
                        continue;
                    }

                    ushort vid = (ushort)Marshal.ReadInt16(connBuf, 12);
                    ushort pid = (ushort)Marshal.ReadInt16(connBuf, 14);
                    byte iProduct = Marshal.ReadByte(connBuf, 19);
                    ushort devAddr = (ushort)Marshal.ReadInt16(connBuf, 25);
                    if (devAddr == 0 || devAddr > 127) continue;

                    List<HidMouseProfile> matchedProfiles = new List<HidMouseProfile>();
                    string hidName = "";
                    for (int pi = 0; pi < allHidMice.Count; pi++)
                    {
                        if (allHidMice[pi].VendorId == vid && allHidMice[pi].ProductId == pid)
                        {
                            matchedProfiles.Add(allHidMice[pi]);
                            if (string.IsNullOrEmpty(hidName) && !string.IsNullOrEmpty(allHidMice[pi].ProductName))
                                hidName = allHidMice[pi].ProductName;
                        }
                    }

                    List<byte> mouseEps;
                    List<byte> hidEps;
                    bool hasKbProto;
                    InspectUsbConfigForMouse(hHub, port, out mouseEps, out hidEps, out hasKbProto);

                    bool isMouse = (matchedProfiles.Count > 0) || (mouseEps.Count > 0) || (vid == 0x3710);
                    if (!isMouse) continue;

                    string prodName = hidName;
                    if (string.IsNullOrEmpty(prodName))
                        prodName = ReadUsbStringDescriptor(hHub, port, iProduct);
                    if (string.IsNullOrEmpty(prodName))
                    {
                        if (vid == 0x3710) prodName = "Pulsar P1 Supercaliber";
                        else prodName = "USB Mouse";
                    }

                    bool dup = false;
                    for (int k = 0; k < outSources.Count; k++)
                    {
                        if (outSources[k].UsbPcapPath == usbPcapPath && outSources[k].DeviceAddress == devAddr)
                        {
                            dup = true;
                            break;
                        }
                    }
                    if (dup) continue;

                    UsbMouseSource src = new UsbMouseSource();
                    src.IsUsbDirect = true;
                    src.UsbPcapPath = usbPcapPath;
                    src.HubPath = hubPath;
                    src.PortIndex = port;
                    src.DeviceAddress = devAddr;
                    src.VendorId = vid;
                    src.ProductId = pid;
                    src.ProductName = prodName;
                    src.HidProfiles = matchedProfiles;
                    if (mouseEps.Count > 0) src.PrimaryMouseEndpoints.AddRange(mouseEps);
                    if (hidEps.Count > 0) src.MouseEndpoints.AddRange(hidEps);
                    else if (mouseEps.Count > 0) src.MouseEndpoints.AddRange(mouseEps);

                    string lowerName = (prodName ?? "").ToLowerInvariant();
                    bool nameIsKb = lowerName.Contains("wooting") || lowerName.Contains("keyboard") || lowerName.Contains("keypad");
                    src.IsKeyboardComposite = nameIsKb || (hasKbProto && mouseEps.Count == 0);

                    string busShort = usbPcapPath.Replace("\\\\.\\", "");
                    string prefix = src.IsKeyboardComposite ? "[USB 키보드/가상마우스]" : "[USB 직접]";
                    src.DisplayName = string.Format("{0} {1} ({2:X4}:{3:X4} | {4} addr {5})",
                        prefix, prodName, vid, pid, busShort, devAddr);
                    outSources.Add(src);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(nodeBuf);
                Marshal.FreeHGlobal(connBuf);
                Marshal.FreeHGlobal(nameBuf);
                NativeMethods.CloseHandle(hHub);
            }
        }

        public static List<UsbMouseSource> DiscoverAllSources(out bool usbPcapInstalled, out bool accessDenied)
        {
            usbPcapInstalled = false;
            accessDenied = false;
            List<UsbMouseSource> results = new List<UsbMouseSource>();
            List<HidMouseProfile> allHidMice = EnumerateWindowsHidMice();

            IntPtr symBuf = Marshal.AllocHGlobal(4096);
            try
            {
                for (int i = 1; i <= 64; i++)
                {
                    string pcapPath = "\\\\.\\USBPcap" + i.ToString(CultureInfo.InvariantCulture);
                    IntPtr h = NativeMethods.CreateFileW(
                        pcapPath, 0,
                        NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE,
                        IntPtr.Zero, NativeMethods.OPEN_EXISTING, 0, IntPtr.Zero);

                    if (h == IntPtr.Zero || h == NativeMethods.INVALID_HANDLE_VALUE)
                    {
                        int err = Marshal.GetLastWin32Error();
                        if (err == NativeMethods.ERROR_ACCESS_DENIED)
                        {
                            usbPcapInstalled = true;
                            accessDenied = true;
                        }
                        continue;
                    }

                    usbPcapInstalled = true;
                    try
                    {
                        byte[] z = new byte[16];
                        Marshal.Copy(z, 0, symBuf, 16);
                        uint ret;
                        if (NativeMethods.DeviceIoControl(h, NativeMethods.IOCTL_USBPCAP_GET_HUB_SYMLINK,
                            IntPtr.Zero, 0, symBuf, 4096, out ret, IntPtr.Zero) && ret >= 2)
                        {
                            string hubSym = Marshal.PtrToStringUni(symBuf);
                            if (!string.IsNullOrEmpty(hubSym))
                            {
                                ScanHubRecursive(NormalizeWinPath(hubSym), pcapPath, 0, allHidMice, results);
                            }
                        }
                    }
                    finally
                    {
                        NativeMethods.CloseHandle(h);
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(symBuf);
            }

            results.Sort(delegate(UsbMouseSource a, UsbMouseSource b)
            {
                int scoreA = (a.IsKeyboardComposite ? 2 : 0) + (a.PrimaryMouseEndpoints.Count > 0 ? 0 : 1);
                int scoreB = (b.IsKeyboardComposite ? 2 : 0) + (b.PrimaryMouseEndpoints.Count > 0 ? 0 : 1);
                if (scoreA != scoreB) return scoreA.CompareTo(scoreB);
                return string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase);
            });

            UsbMouseSource winSrc = new UsbMouseSource();
            winSrc.IsUsbDirect = false;
            winSrc.DisplayName = "[Windows 기본] Raw Input (포그라운드 폴링 / 백그라운드 125Hz 제한)";
            results.Add(winSrc);

            return results;
        }
    }

    public class UsbPcapCaptureSession
    {
        private UsbMouseSource _source;
        private UsbMouseSampleHandler _onSample;
        private Action<string> _onError;
        private IntPtr _hDevice = IntPtr.Zero;
        private IntPtr _hEvent = IntPtr.Zero;
        private Thread _thread;
        private volatile bool _stopRequested = false;

        private byte[] _streamBuf = new byte[262144];
        private int _streamLen = 0;
        private bool _globalHeaderParsed = false;
        private int _prevButtons = 0;
        private bool _hasPrevButtons = false;
        private long _firstUs = -1;
        private long _rawDevPkts = 0;
        private long _decodedPkts = 0;
        private bool _hidProfileDecodedAny = false;
        private byte _lastRawEp = 0;
        private int _lastRawLen = 0;
        private string _lastRawHex = "";
        private readonly object _diagLock = new object();

        public string GetDiagnosticSummary()
        {
            lock (_diagLock)
            {
                if (_decodedPkts > 0) return "";
                string busName = _source.UsbPcapPath.Replace("\\\\.\\", "");
                if (_rawDevPkts == 0)
                    return string.Format("USB 패킷 0개 수신 ({0} addr {1}, HID프로필 {2}개) — 마우스를 움직여도 안 잡히면 동글 포트 변경 또는 [Windows 기본] 사용",
                        busName, _source.DeviceAddress, _source.HidProfiles.Count);
                return string.Format("USB 수신 {0}개 / 디코딩 0개 (EP=0x{1:X2}, len={2}, hex={3}, HID={4}개)",
                    _rawDevPkts, _lastRawEp, _lastRawLen, _lastRawHex, _source.HidProfiles.Count);
            }
        }

        public UsbPcapCaptureSession(UsbMouseSource source, UsbMouseSampleHandler onSample, Action<string> onError)
        {
            _source = source;
            _onSample = onSample;
            _onError = onError;
        }

        private bool SendIoctl(uint ioctl, byte[] inData)
        {
            IntPtr ev = NativeMethods.CreateEventW(IntPtr.Zero, true, false, null);
            if (ev == IntPtr.Zero) return false;
            IntPtr inPtr = IntPtr.Zero;
            uint inLen = (uint)(inData != null ? inData.Length : 0);
            try
            {
                if (inLen > 0)
                {
                    inPtr = Marshal.AllocHGlobal((int)inLen);
                    Marshal.Copy(inData, 0, inPtr, (int)inLen);
                }

                NativeMethods.OVERLAPPED ov = new NativeMethods.OVERLAPPED();
                ov.hEvent = ev;
                uint returned;
                bool ok = NativeMethods.DeviceIoControl(
                    _hDevice, ioctl, inPtr, inLen, IntPtr.Zero, 0, out returned, ref ov);
                if (!ok)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err == NativeMethods.ERROR_IO_PENDING)
                    {
                        ok = NativeMethods.GetOverlappedResult(_hDevice, ref ov, out returned, true);
                    }
                }
                return ok;
            }
            finally
            {
                if (inPtr != IntPtr.Zero) Marshal.FreeHGlobal(inPtr);
                NativeMethods.CloseHandle(ev);
            }
        }

        public bool Start(out int win32Error, out string errMsg)
        {
            win32Error = 0;
            errMsg = "";

            if (_source == null || !_source.IsUsbDirect || _source.DeviceAddress < 1 || _source.DeviceAddress > 127)
            {
                errMsg = "유효한 USB 마우스 소스가 선택되지 않았습니다.";
                return false;
            }

            _hDevice = NativeMethods.CreateFileW(
                _source.UsbPcapPath,
                NativeMethods.GENERIC_READ | NativeMethods.GENERIC_WRITE,
                0, IntPtr.Zero,
                NativeMethods.OPEN_EXISTING,
                NativeMethods.FILE_FLAG_OVERLAPPED,
                IntPtr.Zero);

            if (_hDevice == IntPtr.Zero || _hDevice == NativeMethods.INVALID_HANDLE_VALUE)
            {
                win32Error = Marshal.GetLastWin32Error();
                _hDevice = IntPtr.Zero;
                if (win32Error == NativeMethods.ERROR_ACCESS_DENIED)
                    errMsg = "USBPcap 열기 권한이 거부되었습니다. 관리자 권한으로 실행해 주세요.";
                else if (win32Error == NativeMethods.ERROR_SHARING_VIOLATION)
                    errMsg = "다른 프로그램(P1MouseMonitor 또는 Wireshark 등)이 USBPcap을 사용 중입니다. 종료 후 다시 시도해 주세요.";
                else
                    errMsg = string.Format("USBPcap 장치({0})를 열 수 없습니다. (Win32 오류: {1})", _source.UsbPcapPath, win32Error);
                return false;
            }

            _hEvent = NativeMethods.CreateEventW(IntPtr.Zero, true, false, null);
            if (_hEvent == IntPtr.Zero)
            {
                win32Error = Marshal.GetLastWin32Error();
                errMsg = "USBPcap 이벤트 생성 실패";
                CleanupHandles();
                return false;
            }

            if (!SendIoctl(NativeMethods.IOCTL_USBPCAP_SET_SNAPLEN_SIZE, BitConverter.GetBytes((uint)1024)))
            {
                win32Error = Marshal.GetLastWin32Error();
                errMsg = "USBPcap Snaplen 설정 실패 (오류: " + win32Error + ")";
                CleanupHandles();
                return false;
            }

            if (!SendIoctl(NativeMethods.IOCTL_USBPCAP_SETUP_BUFFER, BitConverter.GetBytes((uint)0x00400000)))
            {
                win32Error = Marshal.GetLastWin32Error();
                errMsg = "USBPcap 버퍼 설정 실패 (오류: " + win32Error + ")";
                CleanupHandles();
                return false;
            }

            byte[] filter = new byte[17];
            uint addr = _source.DeviceAddress;
            filter[addr >> 3] = (byte)(1 << (int)(addr & 7));
            filter[16] = 0;
            if (!SendIoctl(NativeMethods.IOCTL_USBPCAP_START_FILTERING, filter))
            {
                win32Error = Marshal.GetLastWin32Error();
                errMsg = "USBPcap 필터링 시작 실패 (오류: " + win32Error + ")";
                CleanupHandles();
                return false;
            }

            _stopRequested = false;
            _streamLen = 0;
            _globalHeaderParsed = false;
            _prevButtons = 0;
            _hasPrevButtons = false;
            _firstUs = -1;
            lock (_diagLock)
            {
                _rawDevPkts = 0;
                _decodedPkts = 0;
                _hidProfileDecodedAny = false;
                _lastRawEp = 0;
                _lastRawLen = 0;
                _lastRawHex = "";
            }

            _thread = new Thread(ReaderLoop);
            _thread.IsBackground = true;
            _thread.Priority = ThreadPriority.Highest;
            _thread.Start();
            return true;
        }

        public static string RunBusDiagnostic(UsbMouseSource src, bool isAdmin)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("=== MouseAnalyzer Pro v6.1 USB 패킷 진단 ===");
            sb.AppendLine(string.Format("관리자 권한: {0}", isAdmin ? "YES (관리자 모드)" : "NO (일반 권한)"));
            if (src == null || !src.IsUsbDirect)
            {
                sb.AppendLine("선택된 소스: [Windows 기본] Raw Input (USB 직접 마우스를 선택한 뒤 실행해 주세요)");
                return sb.ToString();
            }

            sb.AppendLine(string.Format("선택 장치 : {0}", src.DisplayName));
            sb.AppendLine(string.Format("버스/주소 : {0} | addr={1} | VID:PID={2:X4}:{3:X4}",
                src.UsbPcapPath, src.DeviceAddress, src.VendorId, src.ProductId));

            StringBuilder epSb = new StringBuilder();
            for (int i = 0; i < src.MouseEndpoints.Count; i++)
            {
                if (i > 0) epSb.Append(", ");
                epSb.AppendFormat("0x{0:X2}", src.MouseEndpoints[i]);
            }
            StringBuilder pEpSb = new StringBuilder();
            for (int i = 0; i < src.PrimaryMouseEndpoints.Count; i++)
            {
                if (i > 0) pEpSb.Append(", ");
                pEpSb.AppendFormat("0x{0:X2}", src.PrimaryMouseEndpoints[i]);
            }
            sb.AppendLine("감지된 EP : " + (epSb.Length > 0 ? epSb.ToString() : "(없음)") +
                " | 마우스 기본 EP: " + (pEpSb.Length > 0 ? pEpSb.ToString() : "(자동 0x81)"));
            sb.AppendLine(string.Format("HID 프로필: {0}개", src.HidProfiles.Count));
            for (int i = 0; i < src.HidProfiles.Count; i++)
            {
                HidMouseProfile p = src.HidProfiles[i];
                StringBuilder ridSb = new StringBuilder();
                for (int r = 0; r < p.MouseReportIds.Count; r++)
                {
                    if (r > 0) ridSb.Append(",");
                    ridSb.Append(p.MouseReportIds[r]);
                }
                sb.AppendLine(string.Format("  - Profile[{0}] inLen={1}, useRID={2}, noRID={3}, RIDs=[{4}], X={5}b(s={6},lc={7}), Y={8}b(s={9},lc={10})",
                    i, p.InputReportByteLength, p.UsesReportId, p.HasNoReportId, ridSb.ToString(),
                    p.XBitSize, p.XIsSigned, p.XLinkCollection, p.YBitSize, p.YIsSigned, p.YLinkCollection));
            }

            // Open USBPcapX with filterAll=1 for 2.5s to see ALL live traffic on this bus!
            IntPtr hDev = NativeMethods.CreateFileW(
                src.UsbPcapPath,
                NativeMethods.GENERIC_READ | NativeMethods.GENERIC_WRITE,
                0, IntPtr.Zero,
                NativeMethods.OPEN_EXISTING,
                NativeMethods.FILE_FLAG_OVERLAPPED,
                IntPtr.Zero);

            if (hDev == IntPtr.Zero || hDev == NativeMethods.INVALID_HANDLE_VALUE)
            {
                int err = Marshal.GetLastWin32Error();
                sb.AppendLine(string.Format("\r\n[오류] {0} 열기 실패 (Win32 오류 {1})", src.UsbPcapPath, err));
                if (err == NativeMethods.ERROR_ACCESS_DENIED && isAdmin)
                    sb.AppendLine("-> 이미 관리자 권한인데 오류 5가 발생했습니다. 다른 캡처 프로그램(Wireshark, P1MouseMonitor 등)이 점유 중일 수 있습니다.");
                return sb.ToString();
            }

            IntPtr hEv = NativeMethods.CreateEventW(IntPtr.Zero, true, false, null);
            IntPtr readPtr = Marshal.AllocHGlobal(65536);
            try
            {
                UsbPcapCaptureSession helper = new UsbPcapCaptureSession(src, null, null);
                helper._hDevice = hDev;
                helper.SendIoctl(NativeMethods.IOCTL_USBPCAP_SET_SNAPLEN_SIZE, BitConverter.GetBytes((uint)1024));
                helper.SendIoctl(NativeMethods.IOCTL_USBPCAP_SETUP_BUFFER, BitConverter.GetBytes((uint)0x00400000));
                byte[] filterAll = new byte[17];
                filterAll[16] = 1; // capture all addresses on this bus for 2.5s diagnostic!
                if (!helper.SendIoctl(NativeMethods.IOCTL_USBPCAP_START_FILTERING, filterAll))
                {
                    sb.AppendLine("[오류] 필터링 시작 실패 (Win32 오류 " + Marshal.GetLastWin32Error() + ")");
                    return sb.ToString();
                }

                byte[] buf = new byte[262144];
                int bufLen = 0;
                bool hdrOk = false;
                byte[] tmp = new byte[65536];
                Dictionary<string, int> streamCounts = new Dictionary<string, int>();
                Dictionary<string, string> streamHex = new Dictionary<string, string>();
                int targetRaw = 0;
                int targetDecoded = 0;
                int targetMoved = 0;

                Stopwatch sw = Stopwatch.StartNew();
                while (sw.ElapsedMilliseconds < 2500)
                {
                    NativeMethods.ResetEvent(hEv);
                    NativeMethods.OVERLAPPED ov = new NativeMethods.OVERLAPPED();
                    ov.hEvent = hEv;
                    uint nRead;
                    bool ok = NativeMethods.ReadFile(hDev, readPtr, 65536, out nRead, ref ov);
                    if (!ok)
                    {
                        int err = Marshal.GetLastWin32Error();
                        if (err == NativeMethods.ERROR_IO_PENDING)
                        {
                            uint w = NativeMethods.WaitForSingleObject(hEv, 200);
                            if (w != NativeMethods.WAIT_OBJECT_0)
                            {
                                NativeMethods.CancelIoEx(hDev, IntPtr.Zero);
                                continue;
                            }
                            if (!NativeMethods.GetOverlappedResult(hDev, ref ov, out nRead, false)) continue;
                        }
                        else break;
                    }
                    if (nRead == 0) continue;

                    Marshal.Copy(readPtr, tmp, 0, (int)nRead);
                    if (bufLen + (int)nRead > buf.Length)
                    {
                        byte[] g = new byte[Math.Max(buf.Length * 2, bufLen + (int)nRead)];
                        Buffer.BlockCopy(buf, 0, g, 0, bufLen);
                        buf = g;
                    }
                    Buffer.BlockCopy(tmp, 0, buf, bufLen, (int)nRead);
                    bufLen += (int)nRead;

                    int pos = 0;
                    if (!hdrOk)
                    {
                        if (bufLen < 24) continue;
                        hdrOk = true;
                        pos = 24;
                    }

                    while (bufLen - pos >= 16)
                    {
                        uint inclLen = BitConverter.ToUInt32(buf, pos + 8);
                        if (inclLen > 65536) { bufLen = 0; pos = 0; break; }
                        if (bufLen - pos < 16 + (int)inclLen) break;
                        if (inclLen > 27)
                        {
                            int uOff = pos + 16;
                            ushort hLen = BitConverter.ToUInt16(buf, uOff + 0);
                            if (hLen >= 27 && hLen < inclLen)
                            {
                                uint st = BitConverter.ToUInt32(buf, uOff + 10);
                                ushort fn = BitConverter.ToUInt16(buf, uOff + 14);
                                byte info = buf[uOff + 16];
                                ushort addr = BitConverter.ToUInt16(buf, uOff + 19);
                                byte ep = buf[uOff + 21];
                                byte xfer = buf[uOff + 22];
                                uint dLen = BitConverter.ToUInt32(buf, uOff + 23);

                                if ((info & 0x01) != 0 && dLen > 0 && hLen + dLen <= inclLen)
                                {
                                    string key = string.Format("addr={0} EP=0x{1:X2} xfer={2} fn=0x{3:X4} st=0x{4:X} len={5}",
                                        addr, ep, xfer, fn, st, dLen);
                                    int c;
                                    streamCounts.TryGetValue(key, out c);
                                    streamCounts[key] = c + 1;
                                    if (c == 0 || c == 5)
                                    {
                                        int take = (int)Math.Min(dLen, 12);
                                        StringBuilder hx = new StringBuilder();
                                        for (int k = 0; k < take; k++)
                                        {
                                            if (k > 0) hx.Append(' ');
                                            hx.Append(buf[uOff + hLen + k].ToString("X2"));
                                        }
                                        streamHex[key] = hx.ToString();
                                    }

                                    if (addr == src.DeviceAddress && st == 0 && dLen >= 3)
                                    {
                                        targetRaw++;
                                        int dx, dy, wh, bt;
                                        if (helper.TryDecodeMouseReport(buf, uOff + hLen, (int)dLen, ep, out dx, out dy, out wh, out bt))
                                        {
                                            targetDecoded++;
                                            if (dx != 0 || dy != 0) targetMoved++;
                                        }
                                    }
                                }
                            }
                        }
                        pos += 16 + (int)inclLen;
                    }
                    if (pos > 0)
                    {
                        int rem = bufLen - pos;
                        if (rem > 0) Buffer.BlockCopy(buf, pos, buf, 0, rem);
                        bufLen = rem;
                    }
                }

                try { helper.SendIoctl(NativeMethods.IOCTL_USBPCAP_STOP_FILTERING, null); } catch { }
                helper._hDevice = IntPtr.Zero;

                sb.AppendLine("\r\n[2.5초 스니핑 결과]");
                sb.AppendLine(string.Format("선택 주소(addr={0}) 수신: {1}개 | 디코딩 성공: {2}개 | 좌표 이동 감지: {3}개",
                    src.DeviceAddress, targetRaw, targetDecoded, targetMoved));
                sb.AppendLine(string.Format("\r\n[{0} 버스 전체 수신 패킷 요약]", src.UsbPcapPath));
                if (streamCounts.Count == 0)
                {
                    sb.AppendLine("  (수신된 패킷 없음 — 2.5초 동안 마우스를 움직이지 않았거나 다른 USBPcap 버스에 연결됨)");
                }
                else
                {
                    foreach (KeyValuePair<string, int> kv in streamCounts)
                    {
                        string mark = kv.Key.StartsWith("addr=" + src.DeviceAddress + " ") ? "  ★ " : "    ";
                        sb.AppendLine(string.Format("{0}{1} ({2}회) | HEX: {3}", mark, kv.Key, kv.Value, streamHex[kv.Key]));
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(readPtr);
                if (hEv != IntPtr.Zero) NativeMethods.CloseHandle(hEv);
                NativeMethods.CloseHandle(hDev);
            }
            return sb.ToString();
        }

        public void Stop()
        {
            _stopRequested = true;
            if (_hDevice != IntPtr.Zero)
            {
                try { SendIoctl(NativeMethods.IOCTL_USBPCAP_STOP_FILTERING, null); } catch { }
                try { NativeMethods.CancelIoEx(_hDevice, IntPtr.Zero); } catch { }
            }
            if (_thread != null && _thread.IsAlive)
            {
                _thread.Join(1500);
            }
            CleanupHandles();
        }

        private void CleanupHandles()
        {
            if (_hDevice != IntPtr.Zero)
            {
                try { NativeMethods.CloseHandle(_hDevice); } catch { }
                _hDevice = IntPtr.Zero;
            }
            if (_hEvent != IntPtr.Zero)
            {
                try { NativeMethods.CloseHandle(_hEvent); } catch { }
                _hEvent = IntPtr.Zero;
            }
        }

        private void ReaderLoop()
        {
            const int CHUNK = 65536;
            IntPtr readPtr = Marshal.AllocHGlobal(CHUNK);
            byte[] managedChunk = new byte[CHUNK];
            try
            {
                while (!_stopRequested && _hDevice != IntPtr.Zero)
                {
                    NativeMethods.ResetEvent(_hEvent);
                    NativeMethods.OVERLAPPED ov = new NativeMethods.OVERLAPPED();
                    ov.hEvent = _hEvent;
                    uint bytesRead;
                    bool ok = NativeMethods.ReadFile(_hDevice, readPtr, CHUNK, out bytesRead, ref ov);
                    if (!ok)
                    {
                        int err = Marshal.GetLastWin32Error();
                        if (err == NativeMethods.ERROR_IO_PENDING)
                        {
                            while (!_stopRequested)
                            {
                                uint w = NativeMethods.WaitForSingleObject(_hEvent, 100);
                                if (w == NativeMethods.WAIT_OBJECT_0) break;
                            }
                            if (_stopRequested) break;
                            if (!NativeMethods.GetOverlappedResult(_hDevice, ref ov, out bytesRead, false))
                            {
                                break;
                            }
                        }
                        else
                        {
                            if (!_stopRequested && _onError != null)
                                _onError("USBPcap 읽기 중단 (Win32 오류: " + err + ")");
                            break;
                        }
                    }

                    if (bytesRead == 0)
                    {
                        if (_stopRequested) break;
                        Thread.Sleep(2);
                        continue;
                    }

                    Marshal.Copy(readPtr, managedChunk, 0, (int)bytesRead);
                    FeedPcapBytes(managedChunk, (int)bytesRead);
                }
            }
            catch (Exception ex)
            {
                if (!_stopRequested && _onError != null)
                    _onError("USBPcap 스트림 처리 오류: " + ex.Message);
            }
            finally
            {
                Marshal.FreeHGlobal(readPtr);
            }
        }

        private void FeedPcapBytes(byte[] chunk, int count)
        {
            if (_streamLen + count > _streamBuf.Length)
            {
                byte[] grown = new byte[Math.Max(_streamBuf.Length * 2, _streamLen + count)];
                Buffer.BlockCopy(_streamBuf, 0, grown, 0, _streamLen);
                _streamBuf = grown;
            }
            Buffer.BlockCopy(chunk, 0, _streamBuf, _streamLen, count);
            _streamLen += count;

            int pos = 0;
            if (!_globalHeaderParsed)
            {
                if (_streamLen < 24) return;
                uint magic = BitConverter.ToUInt32(_streamBuf, 0);
                uint linkType = BitConverter.ToUInt32(_streamBuf, 20);
                if (magic != 0xA1B2C3D4 || linkType != 249)
                {
                    if (_onError != null) _onError("예상치 못한 USBPcap 스트림 헤더입니다.");
                    _stopRequested = true;
                    return;
                }
                _globalHeaderParsed = true;
                pos = 24;
            }

            while (_streamLen - pos >= 16)
            {
                uint tsSec = BitConverter.ToUInt32(_streamBuf, pos + 0);
                uint tsUsec = BitConverter.ToUInt32(_streamBuf, pos + 4);
                uint inclLen = BitConverter.ToUInt32(_streamBuf, pos + 8);
                if (inclLen > 65536)
                {
                    _streamLen = 0;
                    return;
                }
                if (_streamLen - pos < 16 + (int)inclLen) break;

                if (inclLen > 27)
                {
                    int uOff = pos + 16;
                    ushort hdrLen = BitConverter.ToUInt16(_streamBuf, uOff + 0);
                    if (hdrLen >= 27 && hdrLen < inclLen)
                    {
                        uint usbdStatus = BitConverter.ToUInt32(_streamBuf, uOff + 10);
                        ushort urbFunc = BitConverter.ToUInt16(_streamBuf, uOff + 14);
                        byte info = _streamBuf[uOff + 16];
                        ushort devAddr = BitConverter.ToUInt16(_streamBuf, uOff + 19);
                        byte endpoint = _streamBuf[uOff + 21];
                        byte transfer = _streamBuf[uOff + 22];
                        uint dataLen = BitConverter.ToUInt32(_streamBuf, uOff + 23);

                        bool isDataTransfer = (transfer == 1 || transfer == 3 || transfer == 0xFE || urbFunc == 0x0009);
                        if (devAddr == _source.DeviceAddress &&
                            isDataTransfer &&
                            (info & 0x01) != 0 &&
                            usbdStatus == 0 &&
                            dataLen >= 3 &&
                            hdrLen + dataLen <= inclLen)
                        {
                            int payloadOff = uOff + hdrLen;
                            int pLen = (int)dataLen;

                            long curRaw = Interlocked.Increment(ref _rawDevPkts);
                            if (curRaw <= 20 || (curRaw & 63) == 0)
                            {
                                int hTake = Math.Min(pLen, 8);
                                StringBuilder hsb = new StringBuilder(hTake * 3);
                                for (int hi = 0; hi < hTake; hi++)
                                {
                                    if (hi > 0) hsb.Append(' ');
                                    hsb.Append(_streamBuf[payloadOff + hi].ToString("X2"));
                                }
                                lock (_diagLock)
                                {
                                    _lastRawEp = endpoint;
                                    _lastRawLen = pLen;
                                    _lastRawHex = hsb.ToString();
                                }
                            }

                            bool epAllowed = ((endpoint & 0x80) != 0 || endpoint == 0) && (
                                (_source.MouseEndpoints.Count == 0) ||
                                _source.MouseEndpoints.Contains(endpoint) ||
                                (Interlocked.Read(ref _decodedPkts) == 0)
                            );
                            if (epAllowed)
                            {
                                int dx, dy, wheel, buttons;
                                if (TryDecodeMouseReport(_streamBuf, payloadOff, pLen, endpoint, out dx, out dy, out wheel, out buttons))
                                {
                                    if (_source.MouseEndpoints.Count > 0 && !_source.MouseEndpoints.Contains(endpoint) && (dx != 0 || dy != 0))
                                    {
                                        _source.MouseEndpoints.Add(endpoint);
                                    }

                                    long rawUs = (long)tsSec * 1000000L + (long)tsUsec;
                                    if (_firstUs < 0) _firstUs = rawUs;
                                    long relUs = rawUs - _firstUs;
                                    if (relUs < 0) relUs = 0;

                                    string btnEv = BuildButtonEvents(buttons);
                                    int left = (buttons & 1) != 0 ? 1 : 0;
                                    int right = (buttons & 2) != 0 ? 1 : 0;
                                    int mid = (buttons & 4) != 0 ? 1 : 0;

                                    if (dx != 0 || dy != 0 || btnEv.Length > 0 || wheel != 0)
                                    {
                                        Interlocked.Increment(ref _decodedPkts);
                                        if (_onSample != null)
                                            _onSample(relUs, dx, dy, left, right, mid, btnEv, wheel);
                                    }
                                }
                            }
                        }
                    }
                }

                pos += 16 + (int)inclLen;
            }

            if (pos > 0)
            {
                int rem = _streamLen - pos;
                if (rem > 0) Buffer.BlockCopy(_streamBuf, pos, _streamBuf, 0, rem);
                _streamLen = rem;
            }
        }

        private string BuildButtonEvents(int curButtons)
        {
            if (!_hasPrevButtons)
            {
                _prevButtons = curButtons;
                _hasPrevButtons = true;
                return "";
            }
            int changed = curButtons ^ _prevButtons;
            if (changed == 0) return "";
            string ev = "";
            if ((changed & 1) != 0) ev = AppendEv(ev, (curButtons & 1) != 0 ? "left_down" : "left_up");
            if ((changed & 2) != 0) ev = AppendEv(ev, (curButtons & 2) != 0 ? "right_down" : "right_up");
            if ((changed & 4) != 0) ev = AppendEv(ev, (curButtons & 4) != 0 ? "middle_down" : "middle_up");
            _prevButtons = curButtons;
            return ev;
        }

        private static string AppendEv(string cur, string add)
        {
            return cur.Length == 0 ? add : (cur + "|" + add);
        }

        private static int SignExtend(uint rawVal, int bitSize, bool isSigned)
        {
            if (isSigned && bitSize > 0 && bitSize < 32)
            {
                uint mask = (1u << bitSize) - 1u;
                uint signBit = 1u << (bitSize - 1);
                rawVal &= mask;
                if ((rawVal & signBit) != 0)
                    return (int)(rawVal | ~mask);
                return (int)rawVal;
            }
            return (int)rawVal;
        }

        private static bool TryExtractHidAxis(HidMouseProfile p, ushort usage, ushort linkCol, int bitSize, bool isSigned, out int val)
        {
            val = 0;
            uint rawVal;
            if (linkCol != 0)
            {
                if (NativeMethods.HidP_GetUsageValue(0, 0x01, linkCol, usage, out rawVal, p.PreparsedData, p.WorkBuf, (uint)p.WorkBuf.Length) == NativeMethods.HIDP_STATUS_SUCCESS)
                {
                    val = SignExtend(rawVal, bitSize, isSigned);
                    return true;
                }
            }
            uint st = NativeMethods.HidP_GetUsageValue(0, 0x01, 0, usage, out rawVal, p.PreparsedData, p.WorkBuf, (uint)p.WorkBuf.Length);
            if (st == NativeMethods.HIDP_STATUS_SUCCESS)
            {
                val = SignExtend(rawVal, bitSize, isSigned);
                return true;
            }
            int scaled;
            if (NativeMethods.HidP_GetScaledUsageValue(0, 0x01, linkCol, usage, out scaled, p.PreparsedData, p.WorkBuf, (uint)p.WorkBuf.Length) == NativeMethods.HIDP_STATUS_SUCCESS)
            {
                val = scaled;
                return true;
            }
            if (linkCol != 0 && NativeMethods.HidP_GetScaledUsageValue(0, 0x01, 0, usage, out scaled, p.PreparsedData, p.WorkBuf, (uint)p.WorkBuf.Length) == NativeMethods.HIDP_STATUS_SUCCESS)
            {
                val = scaled;
                return true;
            }
            return false;
        }

        private static bool DecodeWithProfileBuffer(HidMouseProfile p, out int dx, out int dy, out int wheel, out int buttons)
        {
            dx = 0; dy = 0; wheel = 0; buttons = 0;
            int rx, ry;
            if (!TryExtractHidAxis(p, 0x30, p.XLinkCollection, p.XBitSize, p.XIsSigned, out rx)) return false;
            if (!TryExtractHidAxis(p, 0x31, p.YLinkCollection, p.YBitSize, p.YIsSigned, out ry)) return false;

            dx = rx;
            dy = ry;
            int rw;
            if (TryExtractHidAxis(p, 0x38, p.WheelLinkCollection, p.WheelBitSize, p.WheelIsSigned, out rw))
            {
                wheel = rw * 120;
            }

            uint uLen = (uint)p.UsageBuf.Length;
            if (NativeMethods.HidP_GetUsages(0, 0x09, 0, p.UsageBuf, ref uLen, p.PreparsedData, p.WorkBuf, (uint)p.WorkBuf.Length) == NativeMethods.HIDP_STATUS_SUCCESS)
            {
                int mask = 0;
                for (int ui = 0; ui < uLen; ui++)
                {
                    ushort u = p.UsageBuf[ui];
                    if (u >= 1 && u <= 8) mask |= (1 << (u - 1));
                }
                buttons = mask;
            }
            return true;
        }

        private bool IsPrimaryMouseEndpoint(byte endpoint)
        {
            if (_source.PrimaryMouseEndpoints.Count > 0)
                return _source.PrimaryMouseEndpoints.Contains(endpoint);
            return (endpoint == 0x81) || (_source.MouseEndpoints.Count == 0);
        }

        private bool TryDecodeMouseReport(byte[] buf, int offset, int len, byte endpoint, out int dx, out int dy, out int wheel, out int buttons)
        {
            dx = 0; dy = 0; wheel = 0; buttons = 0;
            if (len < 3) return false;

            // 1A. Ultra-Fast Direct Path: Pulsar P1 Supercaliber (VID 3710, 8-byte report ID=1)
            if (_source.VendorId == 0x3710 && len == 8 && buf[offset] == 0x01)
            {
                buttons = buf[offset + 1];
                dx = (short)(buf[offset + 2] | (buf[offset + 3] << 8));
                dy = (short)(buf[offset + 4] | (buf[offset + 5] << 8));
                wheel = ((sbyte)buf[offset + 6]) * 120;
                return true;
            }

            // 1B. Verified Direct Path: SteelSeries Sensei Pro Mini UWB (1038:1880, EP=0x81, 9-byte no-RID 16-bit)
            if (_source.VendorId == 0x1038 && _source.ProductId == 0x1880 && len == 9 && IsPrimaryMouseEndpoint(endpoint))
            {
                buttons = buf[offset + 0];
                dx = (short)(buf[offset + 1] | (buf[offset + 2] << 8));
                dy = (short)(buf[offset + 3] | (buf[offset + 4] << 8));
                wheel = ((sbyte)buf[offset + 5]) * 120;
                return true;
            }

            // 2. Universal Path: Windows hid.dll (strict length matching prevents auxiliary RID=1 profiles from misreading 9B no-RID packets!)
            bool isPaddedPower2 = (len == 16 || len == 32 || len == 64);
            for (int i = 0; i < _source.HidProfiles.Count; i++)
            {
                HidMouseProfile p = _source.HidProfiles[i];
                if (p.PreparsedData == IntPtr.Zero || p.WorkBuf == null || p.WorkBuf.Length < 3) continue;

                // Mode A: Report includes a leading Report ID byte
                if (p.UsesReportId || p.MouseReportIds.Count > 0)
                {
                    byte rid = buf[offset];
                    bool lenMatchA = (len == p.InputReportByteLength) || (isPaddedPower2 && len > p.InputReportByteLength);
                    if (lenMatchA && (p.MouseReportIds.Count == 0 || p.MouseReportIds.Contains(rid)))
                    {
                        Array.Clear(p.WorkBuf, 0, p.WorkBuf.Length);
                        int copyLen = Math.Min(len, p.WorkBuf.Length);
                        Buffer.BlockCopy(buf, offset, p.WorkBuf, 0, copyLen);
                        if (DecodeWithProfileBuffer(p, out dx, out dy, out wheel, out buttons))
                        {
                            _hidProfileDecodedAny = true;
                            return true;
                        }
                    }
                }

                // Mode B: Report has NO leading Report ID byte (prepend 0x00)
                if (!p.UsesReportId || p.HasNoReportId || p.MouseReportIds.Count == 0)
                {
                    bool lenMatchB = (len + 1 == p.InputReportByteLength) || (isPaddedPower2 && len + 1 > p.InputReportByteLength);
                    if (lenMatchB)
                    {
                        Array.Clear(p.WorkBuf, 0, p.WorkBuf.Length);
                        p.WorkBuf[0] = 0;
                        int copyLen = Math.Min(len, p.WorkBuf.Length - 1);
                        if (copyLen >= 3)
                        {
                            Buffer.BlockCopy(buf, offset, p.WorkBuf, 1, copyLen);
                            if (DecodeWithProfileBuffer(p, out dx, out dy, out wheel, out buttons))
                            {
                                _hidProfileDecodedAny = true;
                                return true;
                            }
                        }
                    }
                }
            }

            // 3. Universal Composite-Dongle Safety Fallback (only on primary HID Mouse endpoint when HidProfiles missed the primary interface!)
            if (!_hidProfileDecodedAny && IsPrimaryMouseEndpoint(endpoint))
            {
                // 3A. Standard No-Report-ID 16-bit Gaming Mouse layout: [Btn 1B][X 2B LE][Y 2B LE][Wheel 1B]... (6~10 bytes)
                if (len >= 6 && len <= 10)
                {
                    int b0 = buf[offset + 0];
                    int fx = (short)(buf[offset + 1] | (buf[offset + 2] << 8));
                    int fy = (short)(buf[offset + 3] | (buf[offset + 4] << 8));
                    int fw = ((sbyte)buf[offset + 5]) * 120;
                    if (Math.Abs(fx) <= 4000 && Math.Abs(fy) <= 4000)
                    {
                        buttons = b0;
                        dx = fx;
                        dy = fy;
                        wheel = fw;
                        return true;
                    }
                }
                // 3B. Standard Boot Mouse 8-bit layout: [Btn 1B][X 1B][Y 1B][Wheel 1B] (3~5 bytes)
                else if (len >= 3 && len <= 5)
                {
                    buttons = buf[offset + 0];
                    dx = (sbyte)buf[offset + 1];
                    dy = (sbyte)buf[offset + 2];
                    wheel = (len >= 4) ? ((sbyte)buf[offset + 3]) * 120 : 0;
                    return true;
                }
            }

            return false;
        }
    }

    // ==========================================================
    // [모듈 7] 실시간 150ms 슬라이딩 윈도우 폴링 테스트 패널 (125~8000Hz)
    // ==========================================================
    public class PollingTestPanel : Panel
    {
        private readonly object _lock = new object();
        private double _currentHz = 0.0;
        private double _peakHz = 0.0;
        private double _avgHz = 0.0;
        private double _p50DtMs = 0.0;
        private double _jitterMs = 0.0;
        private long _totalSamples = 0;
        private int _targetHz = 1000;
        private bool _isActive = false;
        private bool _isBgThrottled = false;
        private bool _isUsbDirect = false;
        private string _diagNotice = "";

        private List<double> _hzHistory = new List<double>(200);
        private List<double> _dtHistory = new List<double>(200);
        private Queue<double> _recentDts = new Queue<double>();
        private Queue<double> _winDts = new Queue<double>();
        private double _winSumMs = 0.0;
        private double _prevDtMs = -1.0;
        private double _jitterSum = 0.0;
        private long _jitterCnt = 0;
        private double _totalActiveMs = 0.0;
        private long _totalActivePkts = 0;
        private long _lastFeedTicks = 0;

        public PollingTestPanel()
        {
            this.DoubleBuffered = true;
            this.BackColor = Color.FromArgb(22, 25, 32);
            this.Resize += delegate { this.Invalidate(); };
        }

        public void SetTargetHz(int hz)
        {
            lock (_lock) { _targetHz = hz > 0 ? hz : 1000; }
            this.Invalidate();
        }

        public void SetRunning(bool active)
        {
            lock (_lock) { _isActive = active; }
            this.Invalidate();
        }

        public void SetUsbDirectMode(bool usbDirect)
        {
            lock (_lock) { _isUsbDirect = usbDirect; _diagNotice = ""; }
            this.Invalidate();
        }

        public void SetDiagNotice(string notice)
        {
            lock (_lock) { _diagNotice = notice ?? ""; }
        }

        public void ResetStats()
        {
            lock (_lock)
            {
                _currentHz = 0.0;
                _peakHz = 0.0;
                _avgHz = 0.0;
                _p50DtMs = 0.0;
                _jitterMs = 0.0;
                _totalSamples = 0;
                _isBgThrottled = false;
                _hzHistory.Clear();
                _dtHistory.Clear();
                _recentDts.Clear();
                _winDts.Clear();
                _winSumMs = 0.0;
                _prevDtMs = -1.0;
                _jitterSum = 0.0;
                _jitterCnt = 0;
                _totalActiveMs = 0.0;
                _totalActivePkts = 0;
                _lastFeedTicks = 0;
            }
            this.Invalidate();
        }

        public void FeedPacket(double dtMs, bool isForeground)
        {
            if (dtMs <= 0.005 || dtMs > 25.0)
            {
                lock (_lock) { _prevDtMs = -1.0; }
                return;
            }

            lock (_lock)
            {
                _lastFeedTicks = Stopwatch.GetTimestamp();
                _totalSamples++;
                _totalActiveMs += dtMs;
                _totalActivePkts++;

                // 150ms sliding window for instant true polling rate (excludes idle pauses!)
                _winDts.Enqueue(dtMs);
                _winSumMs += dtMs;
                while (_winSumMs > 150.0 && _winDts.Count > 5)
                {
                    _winSumMs -= _winDts.Dequeue();
                }

                _recentDts.Enqueue(dtMs);
                if (_recentDts.Count > 120) _recentDts.Dequeue();

                if (_prevDtMs > 0.0)
                {
                    _jitterSum += Math.Abs(dtMs - _prevDtMs);
                    _jitterCnt++;
                }
                _prevDtMs = dtMs;

                if (_winSumMs >= 40.0 && _winDts.Count >= 5)
                {
                    double instHz = (_winDts.Count * 1000.0) / _winSumMs;
                    _currentHz = instHz;
                    if (instHz > _peakHz && instHz <= 12000.0) _peakHz = instHz;
                }

                if (_totalActiveMs > 0.0)
                {
                    _avgHz = (_totalActivePkts * 1000.0) / _totalActiveMs;
                }

                _isBgThrottled = (!isForeground) && (_targetHz >= 500) && (_currentHz >= 105.0 && _currentHz <= 145.0);
            }
        }

        public void GetLiveMetrics(out double curHz, out double p50DtMs, out bool isFresh)
        {
            lock (_lock)
            {
                double idleSec = _lastFeedTicks > 0
                    ? (Stopwatch.GetTimestamp() - _lastFeedTicks) / (double)Stopwatch.Frequency
                    : 999.0;
                isFresh = (idleSec <= 0.45);
                curHz = isFresh ? _currentHz : 0.0;
                p50DtMs = _p50DtMs;
            }
        }

        public void TickRefresh()
        {
            TickRefresh(true);
        }

        // 통계·유휴 초기화·히스토리 갱신은 항상 수행하고, GDI+ 화면 다시 그리기(Invalidate)만 탭이 보일 때 실행
        public void TickRefresh(bool doRepaint)
        {
            lock (_lock)
            {
                double idleSec = _lastFeedTicks > 0
                    ? (Stopwatch.GetTimestamp() - _lastFeedTicks) / (double)Stopwatch.Frequency
                    : 999.0;
                bool isFresh = (idleSec <= 0.45);

                if (!isFresh)
                {
                    _currentHz = 0.0;
                    _winDts.Clear();
                    _winSumMs = 0.0;
                }
                else if (_recentDts.Count >= 5)
                {
                    List<double> sorted = new List<double>(_recentDts);
                    sorted.Sort();
                    _p50DtMs = sorted[sorted.Count / 2];
                }
                if (_jitterCnt > 0)
                {
                    _jitterMs = _jitterSum / _jitterCnt;
                }
                if (_isActive && _totalSamples > 0)
                {
                    _hzHistory.Add(isFresh ? _currentHz : 0.0);
                    _dtHistory.Add(isFresh ? _p50DtMs : 0.0);
                    if (_hzHistory.Count > 160) _hzHistory.RemoveAt(0);
                    if (_dtHistory.Count > 160) _dtHistory.RemoveAt(0);
                }
            }
            if (doRepaint) this.Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int w = this.ClientSize.Width;
            int h = this.ClientSize.Height;
            g.Clear(Color.FromArgb(22, 25, 32));

            double curHz, peakHz, avgHz, p50Dt, jit;
            long samples;
            int tgtHz;
            bool active, throttled, usbDir;
            List<double> hist;

            lock (_lock)
            {
                curHz = _currentHz;
                peakHz = _peakHz;
                avgHz = _avgHz;
                p50Dt = _p50DtMs;
                jit = _jitterMs;
                samples = _totalSamples;
                tgtHz = _targetHz;
                active = _isActive;
                throttled = _isBgThrottled;
                usbDir = _isUsbDirect;
                hist = new List<double>(_hzHistory);
            }

            int pad = 16;
            Rectangle topBox = new Rectangle(pad, pad, w - pad * 2, 145);
            using (SolidBrush bg = new SolidBrush(Color.FromArgb(30, 35, 46)))
            using (Pen bd = new Pen(active ? Color.FromArgb(46, 160, 67) : Color.FromArgb(52, 60, 78), 1.5f))
            {
                g.FillRectangle(bg, topBox);
                g.DrawRectangle(bd, topBox);
            }

            // Big Live Hz Readout
            Color hzCol = Color.FromArgb(88, 166, 255);
            if (curHz >= tgtHz * 0.90) hzCol = Color.FromArgb(63, 185, 80);
            else if (curHz > 0) hzCol = Color.FromArgb(210, 153, 34);

            using (Font bigF = new Font("Consolas", 34f, FontStyle.Bold))
            using (Font lblF = new Font("Malgun Gothic", 9.5f, FontStyle.Bold))
            using (Font subF = new Font("Consolas", 11f, FontStyle.Bold))
            using (SolidBrush hzBr = new SolidBrush(hzCol))
            using (SolidBrush mutBr = new SolidBrush(Color.FromArgb(148, 160, 178)))
            using (SolidBrush txtBr = new SolidBrush(Color.FromArgb(230, 237, 243)))
            {
                string modeHdr = usbDir
                    ? "실측 폴링레이트 ([USB 커널 직접] 150ms 실효 전송률)"
                    : "실측 폴링레이트 ([포그라운드 Raw Input] 150ms 실효 전송률)";
                g.DrawString(modeHdr, lblF, mutBr, topBox.X + 18, topBox.Y + 12);
                string hzTxt = curHz > 0 ? string.Format("{0:F0} Hz", curHz) : (active ? "마우스를 빠르게 돌리세요" : "대기 중");
                Font useBig = curHz > 0 ? bigF : new Font("Malgun Gothic", 20f, FontStyle.Bold);
                g.DrawString(hzTxt, useBig, hzBr, topBox.X + 16, topBox.Y + 40);
                if (useBig != bigF) useBig.Dispose();

                double p50Hz = p50Dt > 0.05 ? (1000.0 / p50Dt) : 0.0;
                int sx = topBox.X + Math.Max(340, topBox.Width / 2 - 60);
                g.DrawString(string.Format("최고(Peak) : {0,6:F0} Hz   |   평균(Avg) : {1,6:F0} Hz", peakHz, avgHz), subF, txtBr, sx, topBox.Y + 24);
                g.DrawString(string.Format("간격(P50)  : {0,6:F3} ms ({1,4:F0}Hz) | 지터: {2:F3}ms", p50Dt, p50Hz, jit), subF, txtBr, sx, topBox.Y + 54);
                g.DrawString(string.Format("목표 설정  : {0,6} Hz   |   유효 샘플 : {1:N0}개", tgtHz, samples), subF, mutBr, sx, topBox.Y + 84);

                string diagTxt;
                lock (_lock) { diagTxt = _diagNotice; }
                string guideMsg = throttled
                    ? "[주의] 현재 다른 창이 앞에 있어 Windows 11 백그라운드 125Hz 제한이 걸렸습니다. 이 창을 클릭한 뒤 마우스를 돌리세요."
                    : (!string.IsNullOrEmpty(diagTxt)
                        ? "[USB 진단] " + diagTxt
                        : (usbDir
                            ? "[USB 커널 직접 모드] 배그/카스2 전체화면 중에도 Windows 11 125Hz 제한 없이 125~8000Hz 원본 USB 패킷이 실측됩니다."
                            : "이 창을 맨 앞에 둔 상태에서 아래 영역 위를 마우스로 빠르게 돌리면 125~8000Hz 실제 폴링이 즉시 측정됩니다."));
                using (Font gF = new Font("Malgun Gothic", 9f, FontStyle.Bold))
                using (SolidBrush gBr = new SolidBrush(throttled ? Color.FromArgb(248, 81, 73) : Color.FromArgb(120, 200, 145)))
                {
                    g.DrawString(guideMsg, gF, gBr, topBox.X + 18, topBox.Bottom - 26);
                }
            }

            // Bottom Live Graph & Pad Area
            Rectangle chartBox = new Rectangle(pad, topBox.Bottom + 14, w - pad * 2, Math.Max(140, h - topBox.Bottom - pad * 2 - 14));
            using (SolidBrush bg = new SolidBrush(Color.FromArgb(27, 32, 42)))
            using (Pen bd = new Pen(Color.FromArgb(52, 60, 78), 1f))
            {
                g.FillRectangle(bg, chartBox);
                g.DrawRectangle(bd, chartBox);
            }

            Rectangle plot = new Rectangle(chartBox.X + 64, chartBox.Y + 34, Math.Max(50, chartBox.Width - 84), Math.Max(60, chartBox.Height - 54));
            using (Font tf = new Font("Malgun Gothic", 9.5f, FontStyle.Bold))
            using (SolidBrush tb = new SolidBrush(Color.FromArgb(220, 230, 240)))
            {
                g.DrawString(string.Format("실시간 실측 폴링 그래프 (초록 점선 = 목표 {0} Hz | 마우스 테스트 영역)", tgtHz), tf, tb, chartBox.X + 14, chartBox.Y + 8);
            }

            double maxHz = Math.Max(tgtHz * 1.25, peakHz * 1.15);
            if (maxHz < 1200.0) maxHz = 1200.0;

            using (Pen grid = new Pen(Color.FromArgb(44, 51, 66), 1f))
            using (Font af = new Font("Consolas", 8.5f))
            using (SolidBrush ab = new SolidBrush(Color.FromArgb(150, 162, 180)))
            {
                g.DrawRectangle(grid, plot);
                for (int i = 0; i <= 4; i++)
                {
                    int gy = plot.Y + (plot.Height * i) / 4;
                    g.DrawLine(grid, plot.X, gy, plot.Right, gy);
                    double val = maxHz * (1.0 - i / 4.0);
                    g.DrawString(string.Format("{0:F0}", val), af, ab, chartBox.X + 8, gy - 6);
                }
            }

            // Target Hz line
            float ty = plot.Bottom - (float)(Math.Min(tgtHz, maxHz) / maxHz) * plot.Height;
            using (Pen tp = new Pen(Color.FromArgb(200, 63, 185, 80), 1.5f))
            {
                tp.DashStyle = DashStyle.Dash;
                g.DrawLine(tp, plot.X, ty, plot.Right, ty);
            }

            if (hist.Count >= 2)
            {
                PointF[] pts = new PointF[hist.Count];
                for (int i = 0; i < hist.Count; i++)
                {
                    float px = plot.X + ((float)i / Math.Max(1, hist.Count - 1)) * plot.Width;
                    float py = plot.Bottom - (float)(Math.Min(hist[i], maxHz) / maxHz) * plot.Height;
                    pts[i] = new PointF(px, py);
                }
                using (Pen hp = new Pen(Color.FromArgb(220, 88, 166, 255), 2.0f))
                {
                    g.DrawLines(hp, pts);
                }
            }
        }
    }

    // ==========================================================
    // 메인 데스크탑 GUI (실시간 30분 로거 + 정밀 분석 대시보드)
    // ==========================================================

    // =========================================================================
    // [모듈 8] 실시간 드래그 풀림(스위치 홀드 해제) 전용 테스트 패널 (v6.1 신규)
    // - 원리: 사용자가 버튼을 누른 채(HOLD) 드래그할 때 스위치 접점 불량으로
    //   PC에 실제 UP 패킷이 수신되고 짧은 시간(기본 200ms) 내 다시 DOWN이
    //   재접촉되는 '순간 풀림'을 1us 타임스탬프 해상도로 포착·시각화함.
    // - 이중 입력 지원:
    //   1) 즉시 테스트 모드: 별도 설정 없이 캔버스 위에서 바로 클릭·드래그 테스트
    //   2) USB/Raw 패킷 정밀 모드: USBPcap/Raw Input 원본 패킷 스트림 직접 연동
    // =========================================================================
    public class DragTestPanel : Panel
    {
        private struct DragPoint
        {
            public float X;
            public float Y;
            public int ButtonIdx; // 0=L, 1=R, 2=M
            public bool NewStroke;
        }

        private struct DropMarker
        {
            public float X;
            public float Y;
            public int ButtonIdx;
            public double GapMs;
        }

        private readonly object _lock = new object();
        private readonly List<DragPoint> _trail = new List<DragPoint>(4096);
        private readonly List<DropMarker> _dropMarkers = new List<DropMarker>(256);
        private readonly List<string> _eventLog = new List<string>(64);

        // 버튼별 상태 머신 (0=좌클릭, 1=우클릭, 2=휠클릭)
        private bool[] _isDown = new bool[3];
        private long[] _downUs = new long[3];          // 1us 패킷/타이머 기준 DOWN 시각 (gapMs/holdMs 정밀 계산용)
        private long[] _lastUpUs = new long[3];        // 1us 패킷/타이머 기준 UP 시각
        private long[] _downWallTicks = new long[3];   // 화면 실시간 홀드 시간 표시용 Stopwatch 틱
        private long[] _lastUpWallTicks = new long[3]; // 정상 해제 타임아웃 판정용 Stopwatch 틱
        private double[] _lastHoldMs = new double[3];
        private double[] _strokeDist = new double[3];
        private double[] _lastStrokeDist = new double[3];
        private float[] _lastUpX = new float[3];
        private float[] _lastUpY = new float[3];
        private bool[] _pendingDrop = new bool[3];

        // 가상 커서 위치 (USB/Raw 패킷 전용 모드용)
        private float _curX = 320f;
        private float _curY = 220f;
        private bool _hasCursor = false;

        // 설정 및 통계
        private int _targetBtn = 0;         // 0=L, 1=R, 2=M, 3=전체(L/R/M)
        private double _gapLimitMs = 200.0; // UP->DOWN 재접촉을 '순간 풀림'으로 볼 최대 간격(ms)
        private bool _packetMode = false;   // true: USBPcap/Raw Input 스트림 직접 연동, false: WinForms 즉시 테스트
        private string _sourceLabel = "즉시 테스트 (WinForms 고해상도 타이머)";

        private int _dragDropCount = 0;
        private int _completedHolds = 0;
        private double _longestHoldSec = 0.0;
        private double _lastDropGapMs = 0.0;
        private long _flashUntilTicks = 0;
        private long _startTicks = Stopwatch.GetTimestamp();
        private double _ticksToUs = 1000000.0 / Stopwatch.Frequency;

        public DragTestPanel()
        {
            this.DoubleBuffered = true;
            this.SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer, true);
            this.BackColor = Color.FromArgb(20, 24, 32);
            this.Cursor = Cursors.Cross;
        }

        public void SetTargetButton(int btnMode)
        {
            lock (_lock) { _targetBtn = btnMode; }
            this.Invalidate();
        }

        public void SetGapLimitMs(double ms)
        {
            lock (_lock) { _gapLimitMs = ms; }
            this.Invalidate();
        }

        public void SetPacketMode(bool enabled, string srcLabel)
        {
            lock (_lock)
            {
                _packetMode = enabled;
                _sourceLabel = enabled ? srcLabel : "즉시 테스트 (WinForms 고해상도 타이머)";
                for (int i = 0; i < 3; i++)
                {
                    _isDown[i] = false;
                    _pendingDrop[i] = false;
                }
            }
            this.Invalidate();
        }

        public void ResetAll()
        {
            lock (_lock)
            {
                _trail.Clear();
                _dropMarkers.Clear();
                _eventLog.Clear();
                for (int i = 0; i < 3; i++)
                {
                    _isDown[i] = false;
                    _downUs[i] = 0;
                    _lastUpUs[i] = 0;
                    _downWallTicks[i] = 0;
                    _lastUpWallTicks[i] = 0;
                    _lastHoldMs[i] = 0.0;
                    _strokeDist[i] = 0.0;
                    _lastStrokeDist[i] = 0.0;
                    _pendingDrop[i] = false;
                }
                _dragDropCount = 0;
                _completedHolds = 0;
                _longestHoldSec = 0.0;
                _lastDropGapMs = 0.0;
                _flashUntilTicks = 0;
                _startTicks = Stopwatch.GetTimestamp();
                _hasCursor = false;
            }
            this.Invalidate();
        }

        private bool IsButtonTracked(int bIdx)
        {
            if (bIdx < 0 || bIdx > 2) return false;
            return (_targetBtn == 3 || _targetBtn == bIdx);
        }

        private static string BtnName(int bIdx)
        {
            if (bIdx == 0) return "좌클릭(L)";
            if (bIdx == 1) return "우클릭(R)";
            return "휠클릭(M)";
        }

        private void AddLogLocked(string msg)
        {
            _eventLog.Insert(0, msg);
            if (_eventLog.Count > 24) _eventLog.RemoveAt(_eventLog.Count - 1);
        }

        private void GetCanvasBounds(out Rectangle canvas)
        {
            int w = Math.Max(300, this.ClientSize.Width);
            int h = Math.Max(220, this.ClientSize.Height);
            int logW = Math.Min(310, Math.Max(220, w / 4));
            canvas = new Rectangle(12, 82, Math.Max(120, w - logW - 32), Math.Max(110, h - 96));
        }

        private void EnsureCursorInsideLocked(Rectangle canvas)
        {
            if (!_hasCursor)
            {
                _curX = canvas.X + canvas.Width * 0.5f;
                _curY = canvas.Y + canvas.Height * 0.5f;
                _hasCursor = true;
            }
        }

        // 버튼 DOWN 엣지 처리 (즉시 모드 / 패킷 정밀 모드 공용 상태 머신)
        private void ProcessButtonDownLocked(int bIdx, long nowUs, float x, float y)
        {
            if (!IsButtonTracked(bIdx)) return;

            long wallNow = Stopwatch.GetTimestamp();
            double tSec = Math.Max(0.0, nowUs / 1000000.0);

            // 직전 UP 이후 임계시간(기본 200ms) 내에 재접촉(DOWN) -> 드래그 풀림(순간 해제) 확정!
            if (_pendingDrop[bIdx] && _lastUpUs[bIdx] > 0)
            {
                double gapMs = (nowUs - _lastUpUs[bIdx]) / 1000.0;
                if (gapMs >= 0.0 && gapMs <= _gapLimitMs &&
                    (_lastHoldMs[bIdx] >= 80.0 || _lastStrokeDist[bIdx] >= 12.0 || gapMs < 35.0))
                {
                    _dragDropCount++;
                    _lastDropGapMs = gapMs;
                    _flashUntilTicks = wallNow + (Stopwatch.Frequency * 450L) / 1000L;

                    DropMarker mk;
                    mk.X = _lastUpX[bIdx];
                    mk.Y = _lastUpY[bIdx];
                    mk.ButtonIdx = bIdx;
                    mk.GapMs = gapMs;
                    _dropMarkers.Add(mk);
                    if (_dropMarkers.Count > 150) _dropMarkers.RemoveAt(0);

                    AddLogLocked(string.Format("[풀림감지] {0:F2}s | {1} | 끊김 {2:F2}ms (직전 유지 {3:F2}s)",
                        tSec, BtnName(bIdx), gapMs, _lastHoldMs[bIdx] / 1000.0));
                }
                else
                {
                    if (_lastHoldMs[bIdx] >= 150.0) _completedHolds++;
                }
                _pendingDrop[bIdx] = false;
            }

            _isDown[bIdx] = true;
            _downUs[bIdx] = nowUs;
            _downWallTicks[bIdx] = wallNow;
            _strokeDist[bIdx] = 0.0;

            DragPoint pt;
            pt.X = x;
            pt.Y = y;
            pt.ButtonIdx = bIdx;
            pt.NewStroke = true;
            _trail.Add(pt);
            if (_trail.Count > 4000) _trail.RemoveRange(0, 800);
        }

        // 버튼 UP 엣지 처리
        private void ProcessButtonUpLocked(int bIdx, long nowUs, float x, float y)
        {
            if (!IsButtonTracked(bIdx)) return;
            if (!_isDown[bIdx]) return;

            long wallNow = Stopwatch.GetTimestamp();
            double holdMs = Math.Max(0.0, (nowUs - _downUs[bIdx]) / 1000.0);
            double holdSec = holdMs / 1000.0;
            if (holdSec > _longestHoldSec) _longestHoldSec = holdSec;

            _isDown[bIdx] = false;
            _lastUpUs[bIdx] = nowUs;
            _lastUpWallTicks[bIdx] = wallNow;
            _lastHoldMs[bIdx] = holdMs;
            _lastStrokeDist[bIdx] = _strokeDist[bIdx];
            _lastUpX[bIdx] = x;
            _lastUpY[bIdx] = y;
            _pendingDrop[bIdx] = true;

            double tSec = Math.Max(0.0, nowUs / 1000000.0);
            if (holdMs >= 80.0 || _strokeDist[bIdx] >= 12.0)
            {
                AddLogLocked(string.Format("[해제] {0:F2}s | {1} | 유지 {2:F2}s | 이동 {3:F0}px",
                    tSec, BtnName(bIdx), holdSec, _strokeDist[bIdx]));
            }
        }

        // USBPcap / Raw Input 패킷 스트림 연동 진입점 (백그라운드/WndProc 스레드 안전)
        public void FeedPacketEvent(long elapsedUs, int dx, int dy, byte evMask)
        {
            Rectangle canvas;
            GetCanvasBounds(out canvas);

            lock (_lock)
            {
                if (!_packetMode) return;
                EnsureCursorInsideLocked(canvas);

                if (dx != 0 || dy != 0)
                {
                    float nextX = _curX + dx * 0.45f;
                    float nextY = _curY + dy * 0.45f;
                    if (nextX < canvas.Left + 4) nextX = canvas.Left + 4;
                    else if (nextX > canvas.Right - 4) nextX = canvas.Right - 4;
                    if (nextY < canvas.Top + 4) nextY = canvas.Top + 4;
                    else if (nextY > canvas.Bottom - 4) nextY = canvas.Bottom - 4;

                    double segDist = Math.Sqrt((double)dx * dx + (double)dy * dy);
                    _curX = nextX;
                    _curY = nextY;

                    for (int b = 0; b < 3; b++)
                    {
                        if (_isDown[b] && IsButtonTracked(b))
                        {
                            _strokeDist[b] += segDist;
                            DragPoint pt;
                            pt.X = _curX;
                            pt.Y = _curY;
                            pt.ButtonIdx = b;
                            pt.NewStroke = false;
                            _trail.Add(pt);
                            if (_trail.Count > 4000) _trail.RemoveRange(0, 800);
                        }
                    }
                }

                if (evMask != 0)
                {
                    if ((evMask & 1) != 0) ProcessButtonDownLocked(0, elapsedUs, _curX, _curY);
                    if ((evMask & 2) != 0) ProcessButtonUpLocked(0, elapsedUs, _curX, _curY);
                    if ((evMask & 4) != 0) ProcessButtonDownLocked(1, elapsedUs, _curX, _curY);
                    if ((evMask & 8) != 0) ProcessButtonUpLocked(1, elapsedUs, _curX, _curY);
                    if ((evMask & 16) != 0) ProcessButtonDownLocked(2, elapsedUs, _curX, _curY);
                    if ((evMask & 32) != 0) ProcessButtonUpLocked(2, elapsedUs, _curX, _curY);
                }
            }
        }

        // 주기적 타이머 갱신 (임계시간 경과한 정상 해제 확정 + 화면 리페인트)
        public void TickRefresh(bool doRepaint)
        {
            long wallNow = Stopwatch.GetTimestamp();
            lock (_lock)
            {
                for (int i = 0; i < 3; i++)
                {
                    if (_pendingDrop[i] && !_isDown[i] && _lastUpWallTicks[i] > 0)
                    {
                        double elapsedSinceUpMs = (wallNow - _lastUpWallTicks[i]) * _ticksToUs / 1000.0;
                        if (elapsedSinceUpMs > _gapLimitMs)
                        {
                            if (_lastHoldMs[i] >= 150.0) _completedHolds++;
                            _pendingDrop[i] = false;
                        }
                    }
                }
            }
            if (doRepaint) this.Invalidate();
        }

        private static int MapMouseButton(MouseButtons btn)
        {
            if (btn == MouseButtons.Left) return 0;
            if (btn == MouseButtons.Right) return 1;
            if (btn == MouseButtons.Middle) return 2;
            return -1;
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            int bIdx = MapMouseButton(e.Button);
            if (bIdx < 0) return;

            Rectangle canvas;
            GetCanvasBounds(out canvas);
            if (!canvas.Contains(e.Location)) return;

            long nowUs = (long)((Stopwatch.GetTimestamp() - _startTicks) * _ticksToUs);
            lock (_lock)
            {
                if (_packetMode) return; // 패킷 정밀 모드에서는 중복 카운트 방지
                _curX = e.X;
                _curY = e.Y;
                _hasCursor = true;
                ProcessButtonDownLocked(bIdx, nowUs, e.X, e.Y);
            }
            this.Invalidate();
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            lock (_lock)
            {
                if (_packetMode) return;
                bool anyDown = false;
                for (int b = 0; b < 3; b++)
                {
                    if (_isDown[b] && IsButtonTracked(b))
                    {
                        anyDown = true;
                        float dx = e.X - _curX;
                        float dy = e.Y - _curY;
                        _strokeDist[b] += Math.Sqrt(dx * dx + dy * dy);

                        DragPoint pt;
                        pt.X = e.X;
                        pt.Y = e.Y;
                        pt.ButtonIdx = b;
                        pt.NewStroke = false;
                        _trail.Add(pt);
                        if (_trail.Count > 4000) _trail.RemoveRange(0, 800);
                    }
                }
                _curX = e.X;
                _curY = e.Y;
                _hasCursor = true;
                if (!anyDown) return;
            }
            this.Invalidate();
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            int bIdx = MapMouseButton(e.Button);
            if (bIdx < 0) return;

            long nowUs = (long)((Stopwatch.GetTimestamp() - _startTicks) * _ticksToUs);
            lock (_lock)
            {
                if (_packetMode) return;
                _curX = e.X;
                _curY = e.Y;
                ProcessButtonUpLocked(bIdx, nowUs, e.X, e.Y);
            }
            this.Invalidate();
        }

        private static Color ButtonColor(int bIdx)
        {
            if (bIdx == 0) return Color.FromArgb(63, 185, 80);  // Green (L)
            if (bIdx == 1) return Color.FromArgb(88, 166, 255); // Blue  (R)
            return Color.FromArgb(210, 153, 34);                // Amber (M)
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int w = this.ClientSize.Width;
            int h = this.ClientSize.Height;
            g.Clear(Color.FromArgb(20, 24, 32));

            Rectangle canvas;
            GetCanvasBounds(out canvas);
            Rectangle logRect = new Rectangle(canvas.Right + 12, canvas.Y, Math.Max(180, w - canvas.Right - 24), canvas.Height);

            int dropCnt, compHolds, targetBtn;
            double longestSec, lastGapMs, gapLim;
            bool pktMode, anyHold = false, isFlashing;
            double curHoldSec = 0.0;
            double curDist = 0.0;
            int activeHoldBtn = -1;
            string srcLbl;
            List<DragPoint> trailCopy;
            List<DropMarker> markCopy;
            List<string> logCopy;
            float cx, cy;
            bool hasCur;

            long nowTicks = Stopwatch.GetTimestamp();

            lock (_lock)
            {
                dropCnt = _dragDropCount;
                compHolds = _completedHolds;
                longestSec = _longestHoldSec;
                lastGapMs = _lastDropGapMs;
                gapLim = _gapLimitMs;
                targetBtn = _targetBtn;
                pktMode = _packetMode;
                srcLbl = _sourceLabel;
                isFlashing = (nowTicks <= _flashUntilTicks);
                cx = _curX; cy = _curY; hasCur = _hasCursor;

                for (int b = 0; b < 3; b++)
                {
                    if (_isDown[b] && IsButtonTracked(b))
                    {
                        anyHold = true;
                        activeHoldBtn = b;
                        curHoldSec = _downWallTicks[b] > 0
                            ? Math.Max(0.0, (nowTicks - _downWallTicks[b]) / (double)Stopwatch.Frequency)
                            : 0.0;
                        curDist = _strokeDist[b];
                        break;
                    }
                }

                trailCopy = new List<DragPoint>(_trail);
                markCopy = new List<DropMarker>(_dropMarkers);
                logCopy = new List<string>(_eventLog);
            }

            // 1. 상단 4개 지표 카드 렌더링
            int cardGap = 10;
            int cardW = Math.Max(140, (w - 24 - cardGap * 3) / 4);
            Rectangle[] cards = new Rectangle[4];
            for (int i = 0; i < 4; i++)
                cards[i] = new Rectangle(12 + i * (cardW + cardGap), 8, cardW, 64);

            string holdStatusMain = anyHold
                ? string.Format("● {0} 유지 중 ({1:F2}초)", BtnName(activeHoldBtn), curHoldSec)
                : "○ 대기 중 (캔버스 드래그)";
            Color holdStatusCol = anyHold ? ButtonColor(activeHoldBtn) : Color.FromArgb(150, 162, 180);

            DrawMetricCard(g, cards[0], "현재 홀드 상태", holdStatusMain,
                anyHold ? string.Format("현재 드래그 이동량: {0:F0} px", curDist) : srcLbl, holdStatusCol);

            DrawMetricCard(g, cards[1], string.Format("순간 풀림 감지 (<={0:F0}ms 재접촉)", gapLim),
                string.Format("{0} 회", dropCnt),
                dropCnt > 0 ? string.Format("최근 끊김 간격: {0:F2} ms", lastGapMs) : "드래그 중 순간 풀림 미감지",
                dropCnt > 0 ? Color.FromArgb(248, 81, 73) : Color.FromArgb(63, 185, 80));

            DrawMetricCard(g, cards[2], "최장 연속 유지 시간",
                string.Format("{0:F2} 초", Math.Max(longestSec, curHoldSec)),
                string.Format("정상 완료 드래그: {0}회", compHolds),
                Color.FromArgb(88, 166, 255));

            string tgtText = targetBtn == 3 ? "전체 (L/R/M)" : BtnName(targetBtn);
            DrawMetricCard(g, cards[3], "감시 대상 및 판정 기준",
                tgtText,
                pktMode ? "모드: USB/Raw 패킷 1us 정밀" : "모드: 캔버스 즉시 테스트",
                Color.FromArgb(210, 153, 34));

            // 2. 드래그 궤적 캔버스 영역
            using (SolidBrush cb = new SolidBrush(Color.FromArgb(14, 17, 23)))
            using (Pen borderPen = new Pen(isFlashing ? Color.FromArgb(248, 81, 73) : (anyHold ? ButtonColor(activeHoldBtn) : Color.FromArgb(48, 56, 72)), isFlashing ? 3f : 1.5f))
            {
                g.FillRectangle(cb, canvas);
                g.DrawRectangle(borderPen, canvas);
            }

            // 배경 격자선
            using (Pen gridPen = new Pen(Color.FromArgb(28, 34, 46), 1f))
            {
                for (int gx = canvas.X + 40; gx < canvas.Right; gx += 40)
                    g.DrawLine(gridPen, gx, canvas.Top + 1, gx, canvas.Bottom - 1);
                for (int gy = canvas.Y + 40; gy < canvas.Bottom; gy += 40)
                    g.DrawLine(gridPen, canvas.Left + 1, gy, canvas.Right - 1, gy);
            }

            // 안내 문구 (궤적 없을 때)
            if (trailCopy.Count == 0)
            {
                using (Font hf = new Font("Malgun Gothic", 11f, FontStyle.Bold))
                using (Font sf = new Font("Malgun Gothic", 9f))
                using (SolidBrush hb = new SolidBrush(Color.FromArgb(140, 152, 170)))
                {
                    StringFormat csf = new StringFormat();
                    csf.Alignment = StringAlignment.Center;
                    csf.LineAlignment = StringAlignment.Center;
                    g.DrawString("이 영역 안에서 마우스 버튼을 꾹 누른 채 천천히/빠르게 계속 드래그해 보세요.",
                        hf, hb, new RectangleF(canvas.X, canvas.Y - 18, canvas.Width, canvas.Height), csf);
                    g.DrawString("드래그 도중 스위치 접점이 풀렸다 다시 붙으면 끊긴 위치에 빨간 원과 끊김 시간(ms)이 즉시 표시됩니다.",
                        sf, hb, new RectangleF(canvas.X, canvas.Y + 14, canvas.Width, canvas.Height), csf);
                }
            }

            // 궤적 선 그리기 (클리핑 적용)
            Region oldClip = g.Clip;
            g.SetClip(canvas);
            for (int i = 1; i < trailCopy.Count; i++)
            {
                DragPoint p0 = trailCopy[i - 1];
                DragPoint p1 = trailCopy[i];
                if (p1.NewStroke || p0.ButtonIdx != p1.ButtonIdx) continue;
                using (Pen tp = new Pen(ButtonColor(p1.ButtonIdx), 2.2f))
                {
                    g.DrawLine(tp, p0.X, p0.Y, p1.X, p1.Y);
                }
            }

            // 순간 풀림 마커(빨간 원 + 끊김 ms 라벨)
            using (Pen mp = new Pen(Color.FromArgb(248, 81, 73), 2.2f))
            using (SolidBrush mb = new SolidBrush(Color.FromArgb(95, 248, 81, 73)))
            using (Font mf = new Font("Consolas", 8.2f, FontStyle.Bold))
            using (SolidBrush mt = new SolidBrush(Color.FromArgb(255, 165, 160)))
            {
                for (int i = 0; i < markCopy.Count; i++)
                {
                    DropMarker mk = markCopy[i];
                    g.FillEllipse(mb, mk.X - 9f, mk.Y - 9f, 18f, 18f);
                    g.DrawEllipse(mp, mk.X - 9f, mk.Y - 9f, 18f, 18f);
                    g.DrawString(string.Format("DROP {0:F1}ms", mk.GapMs), mf, mt, mk.X + 11f, mk.Y - 7f);
                }
            }

            // 패킷 모드일 때 현재 가상 커서 원 표시
            if (pktMode && hasCur)
            {
                using (Pen cp = new Pen(Color.FromArgb(230, 237, 243), 1.5f))
                {
                    g.DrawEllipse(cp, cx - 5f, cy - 5f, 10f, 10f);
                }
            }
            g.Clip = oldClip;

            // 3. 우측 실시간 이벤트 로그 패널
            using (SolidBrush lb = new SolidBrush(Color.FromArgb(26, 31, 41)))
            using (Pen lp = new Pen(Color.FromArgb(48, 56, 72), 1f))
            using (Font lt = new Font("Malgun Gothic", 9.2f, FontStyle.Bold))
            using (Font lf = new Font("Consolas", 8.2f))
            using (SolidBrush tb = new SolidBrush(Color.FromArgb(225, 232, 242)))
            using (SolidBrush tbMut = new SolidBrush(Color.FromArgb(145, 155, 172)))
            using (SolidBrush tbRed = new SolidBrush(Color.FromArgb(255, 130, 125)))
            {
                g.FillRectangle(lb, logRect);
                g.DrawRectangle(lp, logRect);
                g.DrawString("드래그 풀림 / 해제 실시간 로그", lt, tb, logRect.X + 10, logRect.Y + 8);
                g.DrawLine(lp, logRect.X + 8, logRect.Y + 30, logRect.Right - 8, logRect.Y + 30);

                if (logCopy.Count == 0)
                {
                    g.DrawString("아직 기록된 이벤트가 없습니다.\n버튼을 누르고 드래그해 주세요.", lf, tbMut, logRect.X + 10, logRect.Y + 40);
                }
                else
                {
                    float yPos = logRect.Y + 38;
                    for (int i = 0; i < logCopy.Count && yPos < logRect.Bottom - 16; i++)
                    {
                        string row = logCopy[i];
                        bool isDrop = row.StartsWith("[풀림감지]");
                        g.DrawString(row, lf, isDrop ? tbRed : tbMut, new RectangleF(logRect.X + 8, yPos, logRect.Width - 16, 18f));
                        yPos += 19f;
                    }
                }
            }
        }

        private static void DrawMetricCard(Graphics g, Rectangle r, string title, string main, string sub, Color accent)
        {
            using (SolidBrush bg = new SolidBrush(Color.FromArgb(29, 34, 46)))
            using (Pen bd = new Pen(Color.FromArgb(48, 56, 72), 1f))
            using (Font ft = new Font("Malgun Gothic", 8.2f, FontStyle.Bold))
            using (Font fm = new Font("Malgun Gothic", 12f, FontStyle.Bold))
            using (Font fs = new Font("Malgun Gothic", 7.8f))
            using (SolidBrush bt = new SolidBrush(Color.FromArgb(150, 160, 178)))
            using (SolidBrush bm = new SolidBrush(accent))
            using (SolidBrush bs = new SolidBrush(Color.FromArgb(180, 190, 206)))
            {
                g.FillRectangle(bg, r);
                g.DrawRectangle(bd, r);
                g.DrawString(title, ft, bt, r.X + 10, r.Y + 6);
                g.DrawString(main, fm, bm, r.X + 10, r.Y + 23);
                g.DrawString(sub, fs, bs, r.X + 10, r.Y + 46);
            }
        }
    }

    // =========================================================================
    // [모듈 9] 메인 UI 및 Zero-Allocation(구조체 큐) 8000Hz CSV 로거
    // =========================================================================
    public class MainForm : Form
    {
        // Controls
        private ComboBox cmbSource;
        private Button btnRefreshSrc;
        private ComboBox cmbHz;
        private ComboBox cmbDuration;
        private UsbPcapCaptureSession usbSession = null;
        private bool usbPcapInstalled = false;
        private bool usbAccessDenied = false;
        private bool activeUseUsbDirect = false;
        private long lastUsbUs = -1;
        private readonly object liveLock = new object();
        private TextBox txtNote;
        private Button btnStart;
        private Button btnStop;
        private Button btnLoadCsv;
        private Button btnSaveReport;
        private Button btnOpenFolder;

        private Label lblLiveTimer;
        private Label lblLiveHz;
        private Label lblLiveCount;
        private Label lblLiveDelta;
        private Label lblBtnL;
        private Label lblBtnR;
        private Label lblBtnM;
        private Label lblLiveAnom;

        private TabControl tabs;
        private TabPage tabPollPage;
        private TabPage tabDragPage;
        private DragTestPanel dragPanel;
        private Button btnDragPacketToggle;
        private ComboBox cmbDragBtn;
        private ComboBox cmbDragGap;
        private bool isDragPacketTest = false;
        private long dragStartTicks = 0;
        private Label lblOverallBanner;
        private Label[] cardTitles = new Label[4];
        private Label[] cardMain = new Label[4];
        private Label[] cardSub = new Label[4];
        private Panel[] cardPanels = new Panel[4];

        private ChartCanvasPanel chartPanel;
        private Button btnSaveChart;
        private ComboBox cmbFilter;
        private DataGridView gridAnom;
        private TextBox txtReport;
        private Button btnCopyReport;
        private PollingTestPanel pollingPanel;
        private Button btnPollToggle;
        private Button btnPollReset;
        private bool isPollingTest = false;
        private Queue<double> liveActiveDts = new Queue<double>();

        // Recording State
        private bool isRecording = false;
        private int targetDurationSec = 1800;
        private int selectedHz = 1000;
        private string captureDir;
        private string currentCsvPath = "";
        private long startTicks = 0;
        private double ticksToUs = 1000000.0 / Stopwatch.Frequency;
        private long lastPacketTicks = 0;
        private double lastDtMs = 0.0;
        private long packetCount = 0;
        private int liveLeft = 0, liveRight = 0, liveMid = 0;
        private long latchLeftUntilTicks = 0, latchRightUntilTicks = 0, latchMidUntilTicks = 0;
        private int shownLampL = -1, shownLampR = -1, shownLampM = -1;
        private int uiTickCounter = 0;
        private int liveDx = 0, liveDy = 0, prevLiveDx = 0, prevLiveDy = 0;
        private int liveStalls = 0;
        private long secPackets = 0;
        private int liveEffHz = 0;

        // 8000Hz 고속 수집 중 힙 문자열 할당(GC 부담)을 없애기 위한 값 타입(struct) 로그 버퍼
        private struct RawLogEntry
        {
            public long ElapsedUs;
            public int Dx;
            public int Dy;
            public byte Left;
            public byte Right;
            public byte Mid;
            public byte EvMask; // bit0:L_DN, bit1:L_UP, bit2:R_DN, bit3:R_UP, bit4:M_DN, bit5:M_UP
            public int Wheel;
        }

        private IntPtr rawBuffer = IntPtr.Zero;
        private uint rawHeaderSize = 0;
        private readonly object queueLock = new object();
        private Queue<RawLogEntry> writeQueue = new Queue<RawLogEntry>(4096);
        private string activeCaptureModeTag = "Windows 기본 (Raw Input)";
        private Thread writerThread;
        private volatile bool writerStop = false;

        private System.Windows.Forms.Timer uiTimer;
        private AnalysisResult currentResult = null;

        private readonly Color BgDark = Color.FromArgb(22, 25, 32);
        private readonly Color BgCard = Color.FromArgb(31, 36, 48);
        private readonly Color BgInput = Color.FromArgb(40, 47, 62);
        private readonly Color TextPrimary = Color.FromArgb(230, 237, 243);
        private readonly Color TextMuted = Color.FromArgb(148, 160, 178);
        private readonly Color AccentBlue = Color.FromArgb(88, 166, 255);
        private readonly Color AccentGreen = Color.FromArgb(46, 160, 67);
        private readonly Color AccentAmber = Color.FromArgb(210, 153, 34);
        private readonly Color AccentRed = Color.FromArgb(248, 81, 73);

        public MainForm()
        {
            this.Text = "MouseAnalyzer Pro v6.1 — 마우스 폴링·지터·끊김·채터링·드래그풀림 자가 점검 툴";
            this.Size = new Size(1220, 820);
            this.MinimumSize = new Size(1020, 700);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.BackColor = BgDark;
            this.ForeColor = TextPrimary;
            this.Font = new Font("Malgun Gothic", 9.5f);

            try
            {
                captureDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Captures");
                if (!Directory.Exists(captureDir)) Directory.CreateDirectory(captureDir);
            }
            catch
            {
                captureDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "MouseAnalyzerPro_Captures");
                if (!Directory.Exists(captureDir)) Directory.CreateDirectory(captureDir);
            }

            rawBuffer = Marshal.AllocHGlobal(256);
            rawHeaderSize = (uint)Marshal.SizeOf(typeof(NativeMethods.RAWINPUTHEADER));

            try
            {
                NativeMethods.SetPriorityClass(NativeMethods.GetCurrentProcess(), NativeMethods.HIGH_PRIORITY_CLASS);
            }
            catch { }

            BuildLayout();

            uiTimer = new System.Windows.Forms.Timer();
            uiTimer.Interval = 250;
            uiTimer.Tick += OnUiTimerTick;
        }

        private Button CreateBtn(string text, Color bg, int w)
        {
            Button b = new Button();
            b.Text = text;
            b.Width = w;
            b.Height = 32;
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 0;
            b.BackColor = bg;
            b.ForeColor = Color.White;
            b.Font = new Font("Malgun Gothic", 9f, FontStyle.Bold);
            b.Cursor = Cursors.Hand;
            return b;
        }

        private void BuildLayout()
        {
            // 1. Top Control Bar
            Panel topBar = new Panel();
            topBar.Dock = DockStyle.Top;
            topBar.Height = 56;
            topBar.BackColor = BgCard;
            topBar.Padding = new Padding(12, 11, 12, 10);

            FlowLayoutPanel flow = new FlowLayoutPanel();
            flow.Dock = DockStyle.Fill;
            flow.WrapContents = false;
            flow.AutoScroll = true;

            Label lblHz = new Label();
            lblHz.Text = "폴링레이트:";
            lblHz.AutoSize = true;
            lblHz.Margin = new Padding(0, 7, 4, 0);
            lblHz.ForeColor = TextMuted;

            cmbHz = new ComboBox();
            cmbHz.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbHz.Width = 88;
            cmbHz.BackColor = BgInput;
            cmbHz.ForeColor = TextPrimary;
            cmbHz.FlatStyle = FlatStyle.Flat;
            cmbHz.Items.AddRange(new object[] { "125 Hz", "500 Hz", "1000 Hz", "2000 Hz", "4000 Hz", "8000 Hz" });
            cmbHz.SelectedIndex = 2; // 1000 Hz
            cmbHz.Margin = new Padding(0, 3, 12, 0);

            Label lblDur = new Label();
            lblDur.Text = "측정 시간:";
            lblDur.AutoSize = true;
            lblDur.Margin = new Padding(0, 7, 4, 0);
            lblDur.ForeColor = TextMuted;

            cmbDuration = new ComboBox();
            cmbDuration.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbDuration.Width = 84;
            cmbDuration.BackColor = BgInput;
            cmbDuration.ForeColor = TextPrimary;
            cmbDuration.FlatStyle = FlatStyle.Flat;
            cmbDuration.Items.AddRange(new object[] { "1분", "5분", "10분", "30분", "무제한" });
            cmbDuration.SelectedIndex = 3; // 30분
            cmbDuration.Margin = new Padding(0, 3, 12, 0);

            Label lblNote = new Label();
            lblNote.Text = "환경 메모:";
            lblNote.AutoSize = true;
            lblNote.Margin = new Padding(0, 7, 4, 0);
            lblNote.ForeColor = TextMuted;

            txtNote = new TextBox();
            txtNote.Text = "배그 / 카스2";
            txtNote.Width = 115;
            txtNote.BackColor = BgInput;
            txtNote.ForeColor = TextPrimary;
            txtNote.BorderStyle = BorderStyle.FixedSingle;
            txtNote.Margin = new Padding(0, 4, 14, 0);

            btnStart = CreateBtn("● 측정 시작", AccentGreen, 108);
            btnStart.Margin = new Padding(0, 0, 8, 0);
            btnStart.Click += OnStartClick;

            btnStop = CreateBtn("■ 중지 및 분석", AccentRed, 118);
            btnStop.Enabled = false;
            btnStop.BackColor = Color.FromArgb(75, 50, 55);
            btnStop.Margin = new Padding(0, 0, 12, 0);
            btnStop.Click += OnStopClick;

            btnLoadCsv = CreateBtn("기존 CSV 분석", AccentBlue, 115);
            btnLoadCsv.Margin = new Padding(0, 0, 8, 0);
            btnLoadCsv.Click += OnLoadCsvClick;

            btnSaveReport = CreateBtn("리포트 저장", Color.FromArgb(62, 74, 98), 96);
            btnSaveReport.Margin = new Padding(0, 0, 8, 0);
            btnSaveReport.Click += OnSaveReportClick;

            btnOpenFolder = CreateBtn("폴더 열기", Color.FromArgb(62, 74, 98), 86);
            btnOpenFolder.Click += delegate { Process.Start("explorer.exe", captureDir); };

            flow.Controls.AddRange(new Control[] {
                lblHz, cmbHz, lblDur, cmbDuration, lblNote, txtNote,
                btnStart, btnStop, btnLoadCsv, btnSaveReport, btnOpenFolder
            });
            topBar.Controls.Add(flow);

            // 1.5 Universal Input Source Bar (USBPcap Direct vs Windows Raw Input)
            Panel srcBar = new Panel();
            srcBar.Dock = DockStyle.Top;
            srcBar.Height = 44;
            srcBar.BackColor = Color.FromArgb(28, 33, 45);
            srcBar.Padding = new Padding(12, 6, 12, 6);

            FlowLayoutPanel sflow = new FlowLayoutPanel();
            sflow.Dock = DockStyle.Fill;
            sflow.WrapContents = false;

            Label lblSrc = new Label();
            lblSrc.Text = "입력 소스 (마우스):";
            lblSrc.AutoSize = true;
            lblSrc.Margin = new Padding(0, 7, 6, 0);
            lblSrc.ForeColor = AccentBlue;
            lblSrc.Font = new Font("Malgun Gothic", 9f, FontStyle.Bold);

            cmbSource = new ComboBox();
            cmbSource.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbSource.Width = 430;
            cmbSource.BackColor = BgInput;
            cmbSource.ForeColor = TextPrimary;
            cmbSource.FlatStyle = FlatStyle.Flat;
            cmbSource.Margin = new Padding(0, 3, 8, 0);

            btnRefreshSrc = CreateBtn("새로고침", Color.FromArgb(62, 74, 98), 80);
            btnRefreshSrc.Height = 28;
            btnRefreshSrc.Margin = new Padding(0, 1, 6, 0);
            btnRefreshSrc.Click += delegate { RefreshInputSources(); };

            Button btnUsbDiag = CreateBtn("USB 패킷 진단", Color.FromArgb(92, 68, 138), 108);
            btnUsbDiag.Height = 28;
            btnUsbDiag.Margin = new Padding(0, 1, 6, 0);
            btnUsbDiag.Click += OnUsbDiagClick;

            Button btnUsbHelp = CreateBtn("USBPcap 안내", Color.FromArgb(52, 82, 122), 106);
            btnUsbHelp.Height = 28;
            btnUsbHelp.Margin = new Padding(0, 1, 6, 0);
            btnUsbHelp.Click += OnUsbHelpClick;

            bool alreadyAdmin = IsRunningAsAdmin();
            Button btnElevate = CreateBtn(alreadyAdmin ? "관리자 모드 OK" : "관리자 권한 실행",
                alreadyAdmin ? Color.FromArgb(40, 115, 62) : Color.FromArgb(145, 92, 34), 118);
            btnElevate.Height = 28;
            btnElevate.Margin = new Padding(0, 1, 0, 0);
            btnElevate.Enabled = !alreadyAdmin;
            btnElevate.Click += delegate { RestartAsAdmin(); };

            sflow.Controls.AddRange(new Control[] { lblSrc, cmbSource, btnRefreshSrc, btnUsbDiag, btnUsbHelp, btnElevate });
            srcBar.Controls.Add(sflow);

            // 2. Live Telemetry Strip
            Panel liveBar = new Panel();
            liveBar.Dock = DockStyle.Top;
            liveBar.Height = 42;
            liveBar.BackColor = Color.FromArgb(26, 30, 40);
            liveBar.Padding = new Padding(14, 8, 14, 6);

            FlowLayoutPanel lflow = new FlowLayoutPanel();
            lflow.Dock = DockStyle.Fill;
            lflow.WrapContents = false;

            lblLiveTimer = MakeLiveLabel("상태: 대기 중 (30:00)", Color.FromArgb(120, 210, 140), 190);
            lblLiveHz = MakeLiveLabel("실측 폴링: - Hz", AccentBlue, 225);
            lblLiveCount = MakeLiveLabel("패킷: 0", TextPrimary, 130);
            lblLiveDelta = MakeLiveLabel("dx: +0   dy: +0", TextMuted, 150);

            lblBtnL = MakeLamp("L");
            lblBtnR = MakeLamp("R");
            lblBtnM = MakeLamp("M");

            lblLiveAnom = MakeLiveLabel("실시간 끊김 감지: 0회", AccentAmber, 180);
            lblLiveAnom.Margin = new Padding(16, 4, 0, 0);

            lflow.Controls.AddRange(new Control[] {
                lblLiveTimer, lblLiveHz, lblLiveCount, lblLiveDelta,
                lblBtnL, lblBtnR, lblBtnM, lblLiveAnom
            });
            liveBar.Controls.Add(lflow);

            // 3. Main TabControl
            tabs = new TabControl();
            tabs.Dock = DockStyle.Fill;
            tabs.Font = new Font("Malgun Gothic", 9.5f, FontStyle.Bold);

            // Tab 1: Dashboard
            TabPage tabDash = new TabPage("종합 대시보드");
            tabDash.BackColor = BgDark;
            tabDash.Padding = new Padding(14);
            BuildDashboardTab(tabDash);

            // Tab 2: Charts
            TabPage tabChart = new TabPage("진단 그래프");
            tabChart.BackColor = BgDark;
            Panel chartTop = new Panel();
            chartTop.Dock = DockStyle.Top;
            chartTop.Height = 40;
            chartTop.BackColor = BgDark;
            btnSaveChart = CreateBtn("그래프 PNG 이미지로 저장", Color.FromArgb(55, 85, 135), 185);
            btnSaveChart.Location = new Point(14, 4);
            btnSaveChart.Click += OnSaveChartClick;
            chartTop.Controls.Add(btnSaveChart);

            chartPanel = new ChartCanvasPanel();
            chartPanel.Dock = DockStyle.Fill;
            tabChart.Controls.Add(chartPanel);
            tabChart.Controls.Add(chartTop);

            // Tab 3: Anomaly Table
            TabPage tabAnom = new TabPage("이상 이벤트 로그");
            tabAnom.BackColor = BgDark;
            tabAnom.Padding = new Padding(12);
            BuildAnomalyTab(tabAnom);

            // Tab 4: Text Report
            TabPage tabRep = new TabPage("상세 리포트 (텍스트 요약)");
            tabRep.BackColor = BgDark;
            tabRep.Padding = new Padding(12);
            BuildReportTab(tabRep);

            // Tab 5 (placed 2nd): Foreground True Polling Test
            TabPage tabPoll = new TabPage("실측 폴링 테스트 (125~8000Hz)");
            tabPollPage = tabPoll;
            tabPoll.BackColor = BgDark;
            Panel pollTop = new Panel();
            pollTop.Dock = DockStyle.Top;
            pollTop.Height = 44;
            pollTop.BackColor = BgDark;
            pollTop.Padding = new Padding(14, 6, 14, 4);

            btnPollToggle = CreateBtn("▶ 실측 폴링 측정 시작", AccentGreen, 175);
            btnPollToggle.Location = new Point(14, 6);
            btnPollToggle.Click += OnPollToggleClick;

            btnPollReset = CreateBtn("수치 초기화", Color.FromArgb(62, 74, 98), 100);
            btnPollReset.Location = new Point(198, 6);
            btnPollReset.Click += delegate { pollingPanel.ResetStats(); };

            Label pollHint = new Label();
            pollHint.Text = "※ [USB 직접] 선택 시 게임 중에도 1000~8000Hz 원본 실측 | [Windows 기본] 선택 시 이 창 위에서 마우스를 돌려 측정";
            pollHint.AutoSize = true;
            pollHint.Location = new Point(312, 13);
            pollHint.ForeColor = TextMuted;
            pollHint.Font = new Font("Malgun Gothic", 8.8f);

            pollTop.Controls.Add(btnPollToggle);
            pollTop.Controls.Add(btnPollReset);
            pollTop.Controls.Add(pollHint);

            pollingPanel = new PollingTestPanel();
            pollingPanel.Dock = DockStyle.Fill;
            tabPoll.Controls.Add(pollingPanel);
            tabPoll.Controls.Add(pollTop);

            cmbHz.SelectedIndexChanged += delegate
            {
                if (pollingPanel != null) pollingPanel.SetTargetHz(GetSelectedHz());
            };

            // Tab 6 (placed 3rd): 실시간 드래그 풀림(스위치 홀드 해제) 전용 테스트 탭
            TabPage tabDrag = new TabPage("드래그 풀림 테스트");
            tabDragPage = tabDrag;
            tabDrag.BackColor = BgDark;
            Panel dragTop = new Panel();
            dragTop.Dock = DockStyle.Top;
            dragTop.Height = 44;
            dragTop.BackColor = BgDark;
            dragTop.Padding = new Padding(12, 6, 12, 4);

            FlowLayoutPanel dragFlow = new FlowLayoutPanel();
            dragFlow.Dock = DockStyle.Fill;
            dragFlow.WrapContents = false;
            dragFlow.AutoScroll = true;

            Label lblDragBtn = new Label();
            lblDragBtn.Text = "테스트 버튼:";
            lblDragBtn.AutoSize = true;
            lblDragBtn.ForeColor = TextMuted;
            lblDragBtn.Margin = new Padding(0, 8, 4, 0);

            cmbDragBtn = new ComboBox();
            cmbDragBtn.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbDragBtn.Width = 108;
            cmbDragBtn.BackColor = BgInput;
            cmbDragBtn.ForeColor = TextPrimary;
            cmbDragBtn.FlatStyle = FlatStyle.Flat;
            cmbDragBtn.Items.AddRange(new object[] { "좌클릭 (L)", "우클릭 (R)", "휠클릭 (M)", "전체 (L/R/M)" });
            cmbDragBtn.SelectedIndex = 0;
            cmbDragBtn.Margin = new Padding(0, 4, 10, 0);
            cmbDragBtn.SelectedIndexChanged += delegate
            {
                if (dragPanel != null) dragPanel.SetTargetButton(cmbDragBtn.SelectedIndex);
            };

            Label lblDragGap = new Label();
            lblDragGap.Text = "순간풀림 기준:";
            lblDragGap.AutoSize = true;
            lblDragGap.ForeColor = TextMuted;
            lblDragGap.Margin = new Padding(0, 8, 4, 0);

            cmbDragGap = new ComboBox();
            cmbDragGap.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbDragGap.Width = 84;
            cmbDragGap.BackColor = BgInput;
            cmbDragGap.ForeColor = TextPrimary;
            cmbDragGap.FlatStyle = FlatStyle.Flat;
            cmbDragGap.Items.AddRange(new object[] { "100 ms", "200 ms", "300 ms", "500 ms" });
            cmbDragGap.SelectedIndex = 1; // 기본 200ms
            cmbDragGap.Margin = new Padding(0, 4, 12, 0);
            cmbDragGap.SelectedIndexChanged += delegate
            {
                double[] vals = new double[] { 100.0, 200.0, 300.0, 500.0 };
                int idx = cmbDragGap.SelectedIndex;
                if (dragPanel != null && idx >= 0 && idx < vals.Length) dragPanel.SetGapLimitMs(vals[idx]);
            };

            btnDragPacketToggle = CreateBtn("▶ USB/Raw 패킷 정밀 모드", AccentBlue, 185);
            btnDragPacketToggle.Margin = new Padding(0, 0, 8, 0);
            btnDragPacketToggle.Click += OnDragPacketToggleClick;

            Button btnDragReset = CreateBtn("초기화", Color.FromArgb(62, 74, 98), 72);
            btnDragReset.Margin = new Padding(0, 0, 10, 0);
            btnDragReset.Click += delegate { if (dragPanel != null) dragPanel.ResetAll(); };

            Label dragHint = new Label();
            dragHint.Text = "※ 별도 시작 없이 아래 영역에서 꾹 누르고 끌면 즉시 테스트 (1us 패킷 정밀 측정은 파란 버튼 클릭)";
            dragHint.AutoSize = true;
            dragHint.ForeColor = TextMuted;
            dragHint.Font = new Font("Malgun Gothic", 8.6f);
            dragHint.Margin = new Padding(0, 8, 0, 0);

            dragFlow.Controls.AddRange(new Control[] { lblDragBtn, cmbDragBtn, lblDragGap, cmbDragGap, btnDragPacketToggle, btnDragReset, dragHint });
            dragTop.Controls.Add(dragFlow);

            dragPanel = new DragTestPanel();
            dragPanel.Dock = DockStyle.Fill;
            tabDrag.Controls.Add(dragPanel);
            tabDrag.Controls.Add(dragTop);

            // 드래그 테스트 탭은 타이머가 꺼져있어도 정상 해제 집계가 돌도록 경량 100ms 타이머 연동
            tabs.SelectedIndexChanged += delegate
            {
                if (tabs.SelectedTab == tabDragPage && !isRecording && !isPollingTest && !isDragPacketTest)
                {
                    uiTimer.Interval = 100;
                    uiTimer.Start();
                }
                else if (tabs.SelectedTab != tabDragPage && !isRecording && !isPollingTest && !isDragPacketTest)
                {
                    uiTimer.Stop();
                }
            };

            tabs.TabPages.AddRange(new TabPage[] { tabDash, tabPoll, tabDrag, tabChart, tabAnom, tabRep });

            this.Controls.Add(tabs);
            this.Controls.Add(liveBar);
            this.Controls.Add(srcBar);
            this.Controls.Add(topBar);
            RefreshInputSources();
        }

        private Label MakeLiveLabel(string text, Color col, int w)
        {
            Label l = new Label();
            l.Text = text;
            l.ForeColor = col;
            l.Width = w;
            l.Height = 24;
            l.Font = new Font("Consolas", 9.5f, FontStyle.Bold);
            l.Margin = new Padding(0, 4, 10, 0);
            return l;
        }

        private Label MakeLamp(string text)
        {
            Label l = new Label();
            l.Text = text;
            l.Width = 28;
            l.Height = 22;
            l.TextAlign = ContentAlignment.MiddleCenter;
            l.BackColor = Color.FromArgb(45, 52, 66);
            l.ForeColor = TextMuted;
            l.Font = new Font("Consolas", 9f, FontStyle.Bold);
            l.Margin = new Padding(3, 2, 3, 0);
            return l;
        }

        private void BuildDashboardTab(TabPage page)
        {
            Panel banner = new Panel();
            banner.Dock = DockStyle.Top;
            banner.Height = 68;
            banner.BackColor = BgCard;
            banner.Padding = new Padding(16, 10, 16, 10);

            lblOverallBanner = new Label();
            lblOverallBanner.Dock = DockStyle.Fill;
            lblOverallBanner.Text = "상단에서 마우스 폴링레이트와 측정 시간(기본 30분)을 선택한 뒤 [● 측정 시작]을 누르거나, [기존 CSV 분석]으로 파일을 불러오세요.";
            lblOverallBanner.Font = new Font("Malgun Gothic", 10.5f, FontStyle.Bold);
            lblOverallBanner.ForeColor = TextPrimary;
            lblOverallBanner.TextAlign = ContentAlignment.MiddleLeft;
            banner.Controls.Add(lblOverallBanner);

            TableLayoutPanel grid = new TableLayoutPanel();
            grid.Dock = DockStyle.Fill;
            grid.ColumnCount = 2;
            grid.RowCount = 3;
            grid.Padding = new Padding(0, 12, 0, 0);
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 36f));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 36f));
            grid.RowStyles.Add(new RowStyle(SizeType.Percent, 28f));

            // 소프트웨어로 검증 가능한 4대 핵심 카드
            string[] names = new string[] {
                "1. 실측 폴링레이트 및 패킷 간격 분포",
                "2. 패킷 간격(Δt) 지터 및 전송 균일도",
                "3. 이동 중 끊김(Stall)·버스트·OS합산(참고)",
                "4. 클릭 채터링(더블클릭)·버튼 상태(참고)"
            };

            for (int i = 0; i < 4; i++)
            {
                Panel card = new Panel();
                card.Dock = DockStyle.Fill;
                card.BackColor = BgCard;
                card.Margin = new Padding(6);
                card.Padding = new Padding(14, 10, 14, 10);

                Label t = new Label();
                t.Dock = DockStyle.Top;
                t.Height = 24;
                t.Text = names[i];
                t.ForeColor = TextMuted;
                t.Font = new Font("Malgun Gothic", 9.5f, FontStyle.Bold);

                Label m = new Label();
                m.Dock = DockStyle.Top;
                m.Height = 36;
                m.Text = "대기 중";
                m.ForeColor = TextPrimary;
                m.Font = new Font("Malgun Gothic", 14f, FontStyle.Bold);

                Label s = new Label();
                s.Dock = DockStyle.Fill;
                s.Text = "-";
                s.ForeColor = Color.FromArgb(190, 200, 215);
                s.Font = new Font("Consolas", 9.2f);

                card.Controls.Add(s);
                card.Controls.Add(m);
                card.Controls.Add(t);

                cardPanels[i] = card;
                cardTitles[i] = t;
                cardMain[i] = m;
                cardSub[i] = s;

                grid.Controls.Add(card, i % 2, i / 2);
            }

            // 하단 전체 폭: 소프트웨어 측정 범위 및 한계 안내 카드
            Panel guide = new Panel();
            guide.Dock = DockStyle.Fill;
            guide.BackColor = Color.FromArgb(27, 32, 43);
            guide.Margin = new Padding(6);
            guide.Padding = new Padding(14, 10, 14, 10);
            Label gt = new Label();
            gt.Dock = DockStyle.Top;
            gt.Height = 22;
            gt.Text = "소프트웨어 측정 범위 및 한계 안내 (자가 참고용)";
            gt.ForeColor = AccentBlue;
            gt.Font = new Font("Malgun Gothic", 9.5f, FontStyle.Bold);
            Label gs = new Label();
            gs.Dock = DockStyle.Fill;
            gs.ForeColor = TextMuted;
            gs.Font = new Font("Malgun Gothic", 8.8f);
            gs.Text = "• 측정 가능: 실측 폴링레이트, 패킷 간격(Δt) 분포·지터, 이동 중 끊김(Stall)/버스트, 채터링, 드래그 풀림(전용 탭), 휠-미들클릭 오입력\n"
                    + "• 측정 불가: 물리 절대 인풋렉(LDAT/오실로스코프 필요), 신호 자체가 누락된 물리 클릭 씹힘, 갠트리 없는 센서 축 각도 정확도\n"
                    + "• 4K/8K는 Windows 기본(Raw Input)에서 OS 패킷 합산이 발생할 수 있으므로, 정확한 확인은 USBPcap 설치 후 [USB 직접] 모드를 권장합니다.\n"
                    + "• CSV에는 순수 마우스 입력(시간, dx, dy, 클릭, 휠)만 로컬 저장되며 외부 통신이나 키보드 입력 수집은 전혀 없습니다.";
            guide.Controls.Add(gs);
            guide.Controls.Add(gt);
            grid.Controls.Add(guide, 0, 2);
            grid.SetColumnSpan(guide, 2);

            page.Controls.Add(grid);
            page.Controls.Add(banner);
        }

        private void BuildAnomalyTab(TabPage page)
        {
            Panel top = new Panel();
            top.Dock = DockStyle.Top;
            top.Height = 36;
            Label fl = new Label();
            fl.Text = "심각도 필터:";
            fl.AutoSize = true;
            fl.Location = new Point(0, 7);
            fl.ForeColor = TextMuted;

            cmbFilter = new ComboBox();
            cmbFilter.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbFilter.Location = new Point(82, 4);
            cmbFilter.Width = 140;
            cmbFilter.BackColor = BgInput;
            cmbFilter.ForeColor = TextPrimary;
            cmbFilter.Items.AddRange(new object[] { "전체 보기", "심각만 보기", "주의만 보기", "참고만 보기" });
            cmbFilter.SelectedIndex = 0;
            cmbFilter.SelectedIndexChanged += delegate { PopulateAnomalyGrid(); };

            top.Controls.Add(fl);
            top.Controls.Add(cmbFilter);

            gridAnom = new DataGridView();
            gridAnom.Dock = DockStyle.Fill;
            gridAnom.BackgroundColor = BgCard;
            gridAnom.BorderStyle = BorderStyle.None;
            gridAnom.GridColor = Color.FromArgb(48, 56, 72);
            gridAnom.ReadOnly = true;
            gridAnom.AllowUserToAddRows = false;
            gridAnom.AllowUserToDeleteRows = false;
            gridAnom.RowHeadersVisible = false;
            gridAnom.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            gridAnom.EnableHeadersVisualStyles = false;
            gridAnom.ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(40, 47, 62);
            gridAnom.ColumnHeadersDefaultCellStyle.ForeColor = TextPrimary;
            gridAnom.ColumnHeadersDefaultCellStyle.Font = new Font("Malgun Gothic", 9f, FontStyle.Bold);
            gridAnom.ColumnHeadersHeight = 30;
            gridAnom.DefaultCellStyle.BackColor = BgCard;
            gridAnom.DefaultCellStyle.ForeColor = TextPrimary;
            gridAnom.DefaultCellStyle.SelectionBackColor = Color.FromArgb(55, 78, 115);
            gridAnom.DefaultCellStyle.Font = new Font("Consolas", 9f);
            gridAnom.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;

            gridAnom.Columns.Add("Time", "발생 시점 (초)");
            gridAnom.Columns.Add("Severity", "심각도");
            gridAnom.Columns.Add("Category", "유형");
            gridAnom.Columns.Add("Value", "측정값");
            gridAnom.Columns.Add("Detail", "상세 내용");
            gridAnom.Columns[0].FillWeight = 13;
            gridAnom.Columns[1].FillWeight = 10;
            gridAnom.Columns[2].FillWeight = 20;
            gridAnom.Columns[3].FillWeight = 17;
            gridAnom.Columns[4].FillWeight = 40;

            page.Controls.Add(gridAnom);
            page.Controls.Add(top);
        }

        private void BuildReportTab(TabPage page)
        {
            Panel top = new Panel();
            top.Dock = DockStyle.Top;
            top.Height = 40;

            btnCopyReport = CreateBtn("리포트 전체 복사", AccentBlue, 145);
            btnCopyReport.Location = new Point(0, 2);
            btnCopyReport.Click += delegate
            {
                if (!string.IsNullOrEmpty(txtReport.Text))
                {
                    Clipboard.SetText(txtReport.Text);
                    MessageBox.Show("리포트가 클립보드에 복사되었습니다.", "복사 완료", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            };
            top.Controls.Add(btnCopyReport);

            txtReport = new TextBox();
            txtReport.Dock = DockStyle.Fill;
            txtReport.Multiline = true;
            txtReport.ReadOnly = true;
            txtReport.ScrollBars = ScrollBars.Both;
            txtReport.WordWrap = false;
            txtReport.BackColor = BgCard;
            txtReport.ForeColor = TextPrimary;
            txtReport.BorderStyle = BorderStyle.FixedSingle;
            txtReport.Font = new Font("Consolas", 9.5f);

            page.Controls.Add(txtReport);
            page.Controls.Add(top);
        }

        private void RefreshInputSources()
        {
            if (isRecording || isPollingTest) return;
            cmbSource.Items.Clear();
            List<UsbMouseSource> sources = UsbPcapDiscovery.DiscoverAllSources(out usbPcapInstalled, out usbAccessDenied);
            for (int i = 0; i < sources.Count; i++)
            {
                cmbSource.Items.Add(sources[i]);
            }
            if (cmbSource.Items.Count > 0) cmbSource.SelectedIndex = 0;

            if (usbAccessDenied && sources.Count <= 1)
            {
                lblOverallBanner.Text = "[안내] USBPcap이 감지되었으나 관리자 권한이 필요합니다. 상단 [관리자 권한 실행]을 누르면 모든 마우스를 USB에서 직접(1000~8000Hz) 잡을 수 있습니다.";
                lblOverallBanner.ForeColor = Color.FromArgb(245, 200, 95);
            }
            else if (!usbPcapInstalled)
            {
                lblOverallBanner.Text = "[안내] 현재 [Windows 기본] 모드입니다. 배그/카스2 인게임 중에도 125Hz 제한 없이 1000~8000Hz를 직접 측정하려면 상단 [USBPcap 설치 안내]를 눌러주세요.";
                lblOverallBanner.ForeColor = TextPrimary;
            }
            else if (sources.Count > 1)
            {
                lblOverallBanner.Text = string.Format("[USB 직접 캡처 준비 완료] 마우스 {0}대 감지됨! 배그/카스2 실행 중에도 Windows 125Hz 제한 없이 원본 1000~8000Hz 패킷을 직접 수집합니다.", sources.Count - 1);
                lblOverallBanner.ForeColor = Color.FromArgb(120, 225, 145);
            }
        }

        private void OnUsbDiagClick(object sender, EventArgs e)
        {
            if (isRecording || isPollingTest)
            {
                MessageBox.Show("진행 중인 측정을 먼저 중지한 뒤 [USB 패킷 진단]을 실행해 주세요.", "안내", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            UsbMouseSource src = GetSelectedSource();
            if (src == null || !src.IsUsbDirect)
            {
                MessageBox.Show("상단 [입력 소스]에서 [USB 직접] 마우스를 선택한 뒤 실행해 주세요.", "안내", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (!IsRunningAsAdmin())
            {
                if (MessageBox.Show("USB 패킷 진단에는 관리자 권한이 필요합니다.\r\n지금 관리자 권한으로 다시 실행할까요?",
                    "관리자 권한 필요", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                {
                    RestartAsAdmin();
                }
                return;
            }

            MessageBox.Show(
                "확인을 누른 직후 2.5초 동안 테스트할 마우스(센세이 미니 등)를 계속 움직여 주세요.\r\n" +
                "해당 USB 버스의 실제 패킷 주소·엔드포인트·HEX 데이터를 수집합니다.",
                "USB 패킷 진단 시작 (2.5초)", MessageBoxButtons.OK, MessageBoxIcon.Information);

            this.Cursor = Cursors.WaitCursor;
            string report = "";
            try
            {
                report = UsbPcapCaptureSession.RunBusDiagnostic(src, true);
            }
            catch (Exception ex)
            {
                report = "진단 중 오류 발생: " + ex.ToString();
            }
            finally
            {
                this.Cursor = Cursors.Default;
            }

            Form dlg = new Form();
            dlg.Text = "USB 패킷 진단 결과 (v6.1)";
            dlg.Size = new Size(760, 460);
            dlg.StartPosition = FormStartPosition.CenterParent;
            dlg.BackColor = BgDark;
            dlg.ForeColor = TextPrimary;

            TextBox tb = new TextBox();
            tb.Multiline = true;
            tb.ReadOnly = true;
            tb.ScrollBars = ScrollBars.Both;
            tb.WordWrap = false;
            tb.Dock = DockStyle.Fill;
            tb.BackColor = BgCard;
            tb.ForeColor = TextPrimary;
            tb.Font = new Font("Consolas", 9.5f);
            tb.Text = report;

            Panel bottom = new Panel();
            bottom.Dock = DockStyle.Bottom;
            bottom.Height = 44;
            bottom.BackColor = BgDark;
            Button btnCopy = CreateBtn("진단 결과 복사", AccentBlue, 130);
            btnCopy.Location = new Point(12, 7);
            btnCopy.Click += delegate
            {
                try { Clipboard.SetText(tb.Text); MessageBox.Show("진단 결과가 클립보드에 복사되었습니다.", "복사 완료", MessageBoxButtons.OK, MessageBoxIcon.Information); } catch { }
            };
            Button btnOk = CreateBtn("닫기", Color.FromArgb(70, 80, 100), 90);
            btnOk.Location = new Point(152, 7);
            btnOk.Click += delegate { dlg.Close(); };
            bottom.Controls.Add(btnCopy);
            bottom.Controls.Add(btnOk);

            dlg.Controls.Add(tb);
            dlg.Controls.Add(bottom);
            dlg.ShowDialog(this);
        }

        private void OnUsbHelpClick(object sender, EventArgs e)
        {
            string msg =
                "배틀그라운드·카스2 같은 게임 실행 중에도 Windows 11의 125Hz 백그라운드 제한을 완전히 우회하여\r\n" +
                "모든 마우스(Pulsar P1 Supercaliber, 로지텍, 레이저, 소라 등)의 1000~8000Hz USB 패킷을 직접 캡처하려면\r\n" +
                "무료 오픈소스 드라이버인 [USBPcap]이 1회 설치되어 있어야 합니다.\r\n\r\n" +
                "1. 공식 페이지: https://desowin.org/usbpcap/ (또는 Wireshark 설치 시 USBPcap 체크)\r\n" +
                "2. USBPcap 설치 후 PC를 한 번 재부팅\r\n" +
                "3. MouseAnalyzerPro.exe를 [관리자 권한 실행]으로 열면 상단 [입력 소스]에\r\n" +
                "   [USB 직접] 마우스 이름이 자동으로 뜹니다.\r\n\r\n" +
                "지금 브라우저로 USBPcap 공식 다운로드 페이지를 열어드릴까요?";

            if (MessageBox.Show(msg, "USBPcap 설치 안내 (전 마우스 USB 직접 캡처)", MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes)
            {
                try { Process.Start("https://desowin.org/usbpcap/"); } catch { }
            }
        }

        private static bool IsRunningAsAdmin()
        {
            try
            {
                WindowsIdentity id = WindowsIdentity.GetCurrent();
                WindowsPrincipal principal = new WindowsPrincipal(id);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }

        private void RestartAsAdmin()
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = Application.ExecutablePath;
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                Process.Start(psi);
                Application.Exit();
            }
            catch (Exception ex)
            {
                MessageBox.Show("관리자 권한 실행이 취소되었거나 실패했습니다:\r\n" + ex.Message, "안내", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private UsbMouseSource GetSelectedSource()
        {
            if (cmbSource != null && cmbSource.SelectedItem is UsbMouseSource)
                return (UsbMouseSource)cmbSource.SelectedItem;
            return null;
        }

        private void HandleUsbSample(long elapsedUs, int dx, int dy, int left, int right, int mid, string evStr, int wheel)
        {
            double dt = 0.0;
            if (lastUsbUs >= 0)
            {
                dt = (elapsedUs - lastUsbUs) / 1000.0;
                if (dt < 0.0) dt = 0.0;
            }
            lastUsbUs = elapsedUs;

            long nowTicks = Stopwatch.GetTimestamp();
            long latchTicks = (Stopwatch.Frequency * 40L) / 1000L; // 광클 시 최소 40ms 점등 보장

            lock (liveLock)
            {
                lastDtMs = dt;
                liveDx = dx;
                liveDy = dy;
                if ((left == 1 && liveLeft == 0) || (evStr.Length > 0 && evStr.IndexOf("left_down") >= 0))
                    latchLeftUntilTicks = nowTicks + latchTicks;
                if ((right == 1 && liveRight == 0) || (evStr.Length > 0 && evStr.IndexOf("right_down") >= 0))
                    latchRightUntilTicks = nowTicks + latchTicks;
                if ((mid == 1 && liveMid == 0) || (evStr.Length > 0 && evStr.IndexOf("middle_down") >= 0))
                    latchMidUntilTicks = nowTicks + latchTicks;
                liveLeft = left;
                liveRight = right;
                liveMid = mid;
                if (dt > 0.0 && (dx != 0 || dy != 0))
                {
                    pollingPanel.FeedPacket(dt, true);
                    if (dt >= 0.05 && dt <= 25.0)
                    {
                        liveActiveDts.Enqueue(dt);
                        if (liveActiveDts.Count > 60) liveActiveDts.Dequeue();
                    }
                }
                if (isRecording && dt >= 25.0 && dt <= 500.0 && evStr.Length == 0 &&
                    (prevLiveDx * dx + prevLiveDy * dy) > 0 &&
                    (Math.Abs(prevLiveDx) >= 4 || Math.Abs(prevLiveDy) >= 4) &&
                    (Math.Abs(dx) >= 4 || Math.Abs(dy) >= 4))
                {
                    liveStalls++;
                }
                prevLiveDx = dx;
                prevLiveDy = dy;
                if (isRecording)
                {
                    packetCount++;
                    secPackets++;
                }
            }

            byte usbEvMask = 0;
            if (evStr.Length > 0)
            {
                if (evStr.IndexOf("left_down") >= 0) usbEvMask |= 1;
                if (evStr.IndexOf("left_up") >= 0) usbEvMask |= 2;
                if (evStr.IndexOf("right_down") >= 0) usbEvMask |= 4;
                if (evStr.IndexOf("right_up") >= 0) usbEvMask |= 8;
                if (evStr.IndexOf("middle_down") >= 0) usbEvMask |= 16;
                if (evStr.IndexOf("middle_up") >= 0) usbEvMask |= 32;
            }

            if ((isDragPacketTest || isRecording) && dragPanel != null)
            {
                dragPanel.FeedPacketEvent(elapsedUs, dx, dy, usbEvMask);
            }

            if (isRecording)
            {
                byte evMask = usbEvMask;

                RawLogEntry entry;
                entry.ElapsedUs = elapsedUs;
                entry.Dx = dx;
                entry.Dy = dy;
                entry.Left = (byte)left;
                entry.Right = (byte)right;
                entry.Mid = (byte)mid;
                entry.EvMask = evMask;
                entry.Wheel = wheel;

                lock (queueLock)
                {
                    writeQueue.Enqueue(entry);
                }
            }
        }

        private bool StartSelectedInput(bool forRecording)
        {
            UsbMouseSource src = GetSelectedSource();
            activeUseUsbDirect = (src != null && src.IsUsbDirect);
            if (pollingPanel != null) pollingPanel.SetUsbDirectMode(activeUseUsbDirect);
            lastUsbUs = -1;
            lastPacketTicks = 0;

            if (activeUseUsbDirect)
            {
                usbSession = new UsbPcapCaptureSession(src, HandleUsbSample, delegate(string err)
                {
                    try
                    {
                        this.BeginInvoke((MethodInvoker)delegate
                        {
                            lblLiveAnom.Text = "USB 오류: " + err;
                            lblLiveAnom.ForeColor = AccentRed;
                        });
                    }
                    catch { }
                });

                int wErr;
                string errMsg;
                if (!usbSession.Start(out wErr, out errMsg))
                {
                    usbSession = null;
                    activeUseUsbDirect = false;
                    if (wErr == NativeMethods.ERROR_ACCESS_DENIED)
                    {
                        if (!IsRunningAsAdmin())
                        {
                            if (MessageBox.Show("USB 직접 캡처에는 관리자 권한이 필요합니다.\r\n지금 관리자 권한으로 다시 실행할까요?",
                                "관리자 권한 필요", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                            {
                                RestartAsAdmin();
                            }
                        }
                        else
                        {
                            MessageBox.Show(
                                "이미 관리자 권한으로 실행 중이지만 USBPcap 장치 접근이 거부되었습니다 (Win32 오류 5).\r\n\r\n" +
                                "원인: 다른 캡처 프로그램(Wireshark, P1MouseMonitor 등)이나 이전 MouseAnalyzerPro 창이 해당 USB 버스를 점유 중일 수 있습니다.\r\n" +
                                "관련 프로그램을 모두 종료한 뒤 다시 시도해 주세요.",
                                "USBPcap 장치 점유 중", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        }
                    }
                    else
                    {
                        MessageBox.Show(errMsg, "USBPcap 시작 실패", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                    return false;
                }
                return true;
            }
            else
            {
                RegisterMouseRawInput(true);
                return true;
            }
        }

        private void StopSelectedInput()
        {
            if (activeUseUsbDirect)
            {
                if (usbSession != null)
                {
                    usbSession.Stop();
                    usbSession = null;
                }
                activeUseUsbDirect = false;
            }
            else
            {
                RegisterMouseRawInput(false);
            }
        }

        private int GetSelectedHz()
        {
            string s = cmbHz.SelectedItem.ToString().Replace(" Hz", "").Trim();
            int hz;
            return int.TryParse(s, out hz) ? hz : 1000;
        }

        private int GetSelectedDurationSec()
        {
            string s = cmbDuration.SelectedItem.ToString();
            if (s == "1분") return 60;
            if (s == "5분") return 300;
            if (s == "10분") return 600;
            if (s == "30분") return 1800;
            return 0; // 무제한
        }

        private void RegisterMouseRawInput(bool enable)
        {
            try
            {
                if (enable) NativeMethods.timeBeginPeriod(1);
                else NativeMethods.timeEndPeriod(1);
            }
            catch { }

            NativeMethods.RAWINPUTDEVICE[] rid = new NativeMethods.RAWINPUTDEVICE[1];
            rid[0].usUsagePage = 0x01;
            rid[0].usUsage = 0x02;
            rid[0].dwFlags = enable ? NativeMethods.RIDEV_INPUTSINK : NativeMethods.RIDEV_REMOVE;
            rid[0].hwndTarget = enable ? this.Handle : IntPtr.Zero;
            NativeMethods.RegisterRawInputDevices(rid, 1, (uint)Marshal.SizeOf(typeof(NativeMethods.RAWINPUTDEVICE)));
        }

        private void OnDragPacketToggleClick(object sender, EventArgs e)
        {
            if (isRecording)
            {
                MessageBox.Show("로그 측정 중에는 현재 선택된 소스로 드래그 풀림도 함께 기록됩니다.", "안내", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (!isDragPacketTest)
            {
                if (isPollingTest) StopPollingTestOnly();
            if (isDragPacketTest) StopDragPacketTestOnly();
                lock (liveLock)
                {
                    liveLeft = 0; liveRight = 0; liveMid = 0;
                    latchLeftUntilTicks = 0; latchRightUntilTicks = 0; latchMidUntilTicks = 0;
                }
                uiTickCounter = 0;
                UpdateButtonLamps(0, 0, 0);
                dragStartTicks = Stopwatch.GetTimestamp();
                if (!StartSelectedInput(false)) return;

                isDragPacketTest = true;
                string modeDesc = activeUseUsbDirect ? "USB 커널 직접 (USBPcap 1us)" : "Windows Raw Input (1us)";
                dragPanel.SetPacketMode(true, modeDesc);
                uiTimer.Interval = 16;
                uiTimer.Start();

                btnDragPacketToggle.Text = "■ 패킷 정밀 모드 중지";
                btnDragPacketToggle.BackColor = AccentRed;
                btnStart.Enabled = false;
                btnPollToggle.Enabled = false;
                cmbSource.Enabled = false;
                btnRefreshSrc.Enabled = false;
                lblLiveTimer.Text = activeUseUsbDirect ? "● [USB 직접] 드래그 풀림 감시 중" : "● [Raw Input] 드래그 풀림 감시 중";
            }
            else
            {
                StopDragPacketTestOnly();
            }
        }

        private void StopDragPacketTestOnly()
        {
            if (!isDragPacketTest) return;
            isDragPacketTest = false;
            StopSelectedInput();
            if (tabs == null || tabs.SelectedTab != tabDragPage)
            {
                uiTimer.Stop();
                uiTimer.Interval = 250;
            }
            else
            {
                uiTimer.Interval = 100;
            }
            lock (liveLock)
            {
                liveLeft = 0; liveRight = 0; liveMid = 0;
                latchLeftUntilTicks = 0; latchRightUntilTicks = 0; latchMidUntilTicks = 0;
            }
            UpdateButtonLamps(0, 0, 0);
            if (dragPanel != null) dragPanel.SetPacketMode(false, "");
            btnDragPacketToggle.Text = "▶ USB/Raw 패킷 정밀 모드";
            btnDragPacketToggle.BackColor = AccentBlue;
            btnStart.Enabled = true;
            btnPollToggle.Enabled = true;
            cmbSource.Enabled = true;
            btnRefreshSrc.Enabled = true;
            lblLiveTimer.Text = "상태: 드래그 정밀 모드 종료";
        }

        private void OnPollToggleClick(object sender, EventArgs e)
        {
            if (isRecording)
            {
                MessageBox.Show("30분 로그 측정 중에는 이미 실시간 폴링이 함께 측정되고 있습니다.", "안내", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (isDragPacketTest) StopDragPacketTestOnly();
            if (!isPollingTest)
            {
                lock (liveLock)
                {
                    liveActiveDts.Clear();
                    liveLeft = 0; liveRight = 0; liveMid = 0;
                    latchLeftUntilTicks = 0; latchRightUntilTicks = 0; latchMidUntilTicks = 0;
                }
                uiTickCounter = 0;
                UpdateButtonLamps(0, 0, 0);
                pollingPanel.SetTargetHz(GetSelectedHz());
                pollingPanel.ResetStats();
                if (!StartSelectedInput(false)) return;
                isPollingTest = true;
                pollingPanel.SetRunning(true);
                uiTimer.Interval = 16; // 60Hz 초고속 L/R/M 램프 & 실시간 좌표 갱신
                uiTimer.Start();
                btnPollToggle.Text = "■ 폴링 측정 중지";
                btnPollToggle.BackColor = AccentRed;
                btnStart.Enabled = false;
                if (btnDragPacketToggle != null) btnDragPacketToggle.Enabled = false;
                cmbSource.Enabled = false;
                btnRefreshSrc.Enabled = false;
                lblLiveTimer.Text = activeUseUsbDirect ? "● [USB 직접] 폴링 실측 중" : "● 포그라운드 폴링 실측 중";
            }
            else
            {
                StopPollingTestOnly();
            }
        }

        private void StopPollingTestOnly()
        {
            if (!isPollingTest) return;
            isPollingTest = false;
            StopSelectedInput();
            uiTimer.Stop();
            uiTimer.Interval = 250;
            lock (liveLock)
            {
                liveLeft = 0; liveRight = 0; liveMid = 0;
                latchLeftUntilTicks = 0; latchRightUntilTicks = 0; latchMidUntilTicks = 0;
            }
            UpdateButtonLamps(0, 0, 0);
            pollingPanel.SetRunning(false);
            btnPollToggle.Text = "▶ 실측 폴링 측정 시작";
            btnPollToggle.BackColor = AccentGreen;
            btnStart.Enabled = true;
            if (btnDragPacketToggle != null) btnDragPacketToggle.Enabled = true;
            cmbSource.Enabled = true;
            btnRefreshSrc.Enabled = true;
            lblLiveTimer.Text = "상태: 폴링 측정 완료";
        }

        private void OnStartClick(object sender, EventArgs e)
        {
            if (isRecording) return;

            selectedHz = GetSelectedHz();
            targetDurationSec = GetSelectedDurationSec();
            string ts = DateTime.Now.ToString("yyyyMMdd_HHmmss");
            currentCsvPath = Path.Combine(captureDir, string.Format("MouseLog_{0}Hz_{1}.csv", selectedHz, ts));

            if (isPollingTest) StopPollingTestOnly();
            packetCount = 0;
            secPackets = 0;
            liveEffHz = 0;
            liveActiveDts.Clear();
            pollingPanel.SetTargetHz(selectedHz);
            pollingPanel.ResetStats();
            pollingPanel.SetRunning(true);
            liveLeft = 0; liveRight = 0; liveMid = 0;
            latchLeftUntilTicks = 0; latchRightUntilTicks = 0; latchMidUntilTicks = 0;
            uiTickCounter = 0;
            UpdateButtonLamps(0, 0, 0);
            liveDx = 0; liveDy = 0; prevLiveDx = 0; prevLiveDy = 0;
            liveStalls = 0;
            lastPacketTicks = 0;
            lastDtMs = 0.0;

            UsbMouseSource selSrc = GetSelectedSource();
            activeCaptureModeTag = (selSrc != null && selSrc.IsUsbDirect)
                ? ("USB 커널 직접 (USBPcap | " + selSrc.ProductName + ")")
                : "Windows 기본 (Raw Input)";

            lock (queueLock)
            {
                writeQueue.Clear();
            }

            startTicks = Stopwatch.GetTimestamp();
            isRecording = true;
            if (!StartSelectedInput(true))
            {
                isRecording = false;
                pollingPanel.SetRunning(false);
                return;
            }

            writerStop = false;
            string outPath = currentCsvPath;
            string modeHeader = activeCaptureModeTag;
            writerThread = new Thread(delegate() { WriterLoop(outPath, modeHeader); });
            writerThread.IsBackground = true;
            writerThread.Start();
            uiTimer.Interval = 16; // 60Hz 초고속 L/R/M 램프 & 실시간 좌표 갱신
            uiTimer.Start();

            btnStart.Enabled = false;
            btnStart.BackColor = Color.FromArgb(45, 70, 52);
            btnStop.Enabled = true;
            btnStop.BackColor = AccentRed;
            btnLoadCsv.Enabled = false;
            cmbHz.Enabled = false;
            cmbDuration.Enabled = false;
            cmbSource.Enabled = false;
            btnRefreshSrc.Enabled = false;

            if (dragPanel != null) dragPanel.SetPacketMode(true, activeUseUsbDirect ? "USB 커널 직접 (녹화 연동)" : "Windows Raw Input (녹화 연동)");
            if (btnDragPacketToggle != null) btnDragPacketToggle.Enabled = false;
            string modeTag = activeUseUsbDirect ? "USB 직접 캡처 (OS 제한 우회)" : "Windows 기본 Raw Input";
            lblOverallBanner.Text = string.Format("● [{0}] 실시간 기록 중 ({1}Hz)... 게임을 평소처럼 플레이하신 뒤 자동 종료를 기다리거나 [■ 중지 및 분석]을 누르세요.", modeTag, selectedHz);
        }

        // 백그라운드 파일 기록 스레드: 구조체 큐에서 꺼내 StringBuilder로 포맷 후 대용량 버퍼(128KB)로 일괄 기록
        private static void AppendEvMask(StringBuilder sb, byte mask)
        {
            if (mask == 0) return;
            bool first = true;
            if ((mask & 1) != 0) { sb.Append("left_down"); first = false; }
            if ((mask & 2) != 0) { if (!first) sb.Append('|'); sb.Append("left_up"); first = false; }
            if ((mask & 4) != 0) { if (!first) sb.Append('|'); sb.Append("right_down"); first = false; }
            if ((mask & 8) != 0) { if (!first) sb.Append('|'); sb.Append("right_up"); first = false; }
            if ((mask & 16) != 0) { if (!first) sb.Append('|'); sb.Append("middle_down"); first = false; }
            if ((mask & 32) != 0) { if (!first) sb.Append('|'); sb.Append("middle_up"); }
        }

        private void WriterLoop(string path, string captureModeHeader)
        {
            try
            {
                using (StreamWriter sw = new StreamWriter(path, false, new UTF8Encoding(false), 1024 * 128))
                {
                    // 분석기가 수집 모드를 자동 식별할 수 있도록 메타데이터 주석 기록
                    sw.WriteLine("# capture_mode=" + captureModeHeader);
                    sw.WriteLine("elapsed_us,x,y,left,right,middle,button_event,wheel");

                    List<RawLogEntry> local = new List<RawLogEntry>(1024);
                    StringBuilder lineBuf = new StringBuilder(96);
                    while (true)
                    {
                        local.Clear();
                        lock (queueLock)
                        {
                            while (writeQueue.Count > 0 && local.Count < 2000)
                                local.Add(writeQueue.Dequeue());
                        }
                        if (local.Count > 0)
                        {
                            for (int i = 0; i < local.Count; i++)
                            {
                                RawLogEntry e = local[i];
                                lineBuf.Length = 0;
                                lineBuf.Append(e.ElapsedUs).Append(',')
                                       .Append(e.Dx).Append(',')
                                       .Append(e.Dy).Append(',')
                                       .Append(e.Left).Append(',')
                                       .Append(e.Right).Append(',')
                                       .Append(e.Mid).Append(',');
                                AppendEvMask(lineBuf, e.EvMask);
                                lineBuf.Append(',').Append(e.Wheel);
                                sw.WriteLine(lineBuf.ToString());
                            }
                        }
                        else if (writerStop)
                        {
                            break;
                        }
                        else
                        {
                            Thread.Sleep(15);
                        }
                    }
                    sw.Flush();
                }
            }
            catch { }
        }

        private void OnStopClick(object sender, EventArgs e)
        {
            StopAndAnalyze();
        }

        private void StopAndAnalyze()
        {
            if (!isRecording) return;
            isRecording = false;
            StopSelectedInput();
            uiTimer.Stop();
            uiTimer.Interval = 250;
            lock (liveLock)
            {
                liveLeft = 0; liveRight = 0; liveMid = 0;
                latchLeftUntilTicks = 0; latchRightUntilTicks = 0; latchMidUntilTicks = 0;
            }
            UpdateButtonLamps(0, 0, 0);
            pollingPanel.SetRunning(false);

            writerStop = true;
            if (writerThread != null && writerThread.IsAlive)
            {
                writerThread.Join(3000);
            }

            btnStart.Enabled = true;
            btnStart.BackColor = AccentGreen;
            btnStop.Enabled = false;
            btnStop.BackColor = Color.FromArgb(75, 50, 55);
            if (dragPanel != null) dragPanel.SetPacketMode(false, "");
            if (btnDragPacketToggle != null) btnDragPacketToggle.Enabled = true;
            btnLoadCsv.Enabled = true;
            cmbHz.Enabled = true;
            cmbDuration.Enabled = true;
            cmbSource.Enabled = true;
            btnRefreshSrc.Enabled = true;

            lblLiveTimer.Text = "상태: 분석 중...";
            RunAnalysisAsync(currentCsvPath, selectedHz, txtNote.Text.Trim());
        }

        private void OnLoadCsvClick(object sender, EventArgs e)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Filter = "CSV 로그 파일 (*.csv)|*.csv|모든 파일 (*.*)|*.*";
                ofd.InitialDirectory = captureDir;
                if (ofd.ShowDialog() == DialogResult.OK)
                {
                    RunAnalysisAsync(ofd.FileName, GetSelectedHz(), txtNote.Text.Trim());
                }
            }
        }

        private void RunAnalysisAsync(string path, int hz, string note)
        {
            lblOverallBanner.Text = "데이터를 정밀 분석하고 있습니다... (대용량 30분 로그의 경우 수 초 소요)";
            this.Cursor = Cursors.WaitCursor;

            Thread t = new Thread(delegate()
            {
                AnalysisResult res = null;
                string err = null;
                try
                {
                    res = MouseAnalyzerEngine.AnalyzeCsv(path, hz, note);
                    // Auto-save TXT report next to CSV
                    string autoRep = Path.ChangeExtension(path, null) + "_report.txt";
                    File.WriteAllText(autoRep, res.FullReportText, Encoding.UTF8);
                }
                catch (Exception ex)
                {
                    err = ex.Message;
                }

                this.BeginInvoke((MethodInvoker)delegate
                {
                    this.Cursor = Cursors.Default;
                    if (err != null)
                    {
                        MessageBox.Show("분석 중 오류가 발생했습니다:\n" + err, "오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        lblLiveTimer.Text = "상태: 오류 발생";
                        return;
                    }
                    DisplayResult(res);
                });
            });
            t.IsBackground = true;
            t.Start();
        }

        private Color LevelColor(int level)
        {
            if (level == 2) return AccentRed;
            if (level == 1) return AccentAmber;
            return AccentGreen;
        }

        private void DisplayResult(AnalysisResult r)
        {
            currentResult = r;
            lblLiveTimer.Text = string.Format("분석 완료 ({0:F1}초)", r.DurationSec);
            lblOverallBanner.Text = r.OverallSummary;
            int maxLvl = Math.Max(Math.Max(r.LagLevel, r.SensorLevel), r.ClickLevel);
            lblOverallBanner.ForeColor = maxLvl == 2 ? Color.FromArgb(255, 130, 125) : (maxLvl == 1 ? Color.FromArgb(245, 200, 95) : Color.FromArgb(120, 225, 145));

            // 카드 1: 실측 폴링레이트 및 패킷 간격 분포
            if (r.CoalescingDetected)
            {
                cardMain[0].Text = string.Format("OS 백그라운드 제한 (~{0:F0} Hz)", r.EffectiveHz);
                cardMain[0].ForeColor = AccentAmber;
                cardSub[0].Text = string.Format(
                    "중앙값(P50): {0:F3} ms  |  P95: {1:F3} ms  |  P99: {2:F3} ms\r\n" +
                    "Win11 백그라운드 125Hz 병합 감지 (수집: {3})\r\n" +
                    "※ 인게임 원본 측정은 USBPcap 설치 후 [USB 직접] 모드를 사용하세요.",
                    r.P50DtMs, r.P95DtMs, r.P99DtMs, r.CaptureMode);
            }
            else
            {
                cardMain[0].Text = string.Format("실측 ~{0:F0} Hz (목표 {1} Hz)", r.EffectiveHz, r.TargetHz);
                cardMain[0].ForeColor = LevelColor(r.PollingLevel);
                cardSub[0].Text = string.Format(
                    "중앙값(P50): {0:F3} ms  |  P95: {1:F3} ms  |  P99: {2:F3} ms\r\n" +
                    "목표 적합률: {3:F1}%  |  미세 지연: {4:F1}%  |  이탈: {5:F1}%\r\n" +
                    "수집 모드: {6}",
                    r.P50DtMs, r.P95DtMs, r.P99DtMs,
                    r.InTargetPct, r.MildDelayPct, r.SevereDelayPct, r.CaptureMode);
            }

            // 카드 2: 패킷 간격(Δt) 지터 및 전송 균일도
            cardMain[1].Text = r.LagGrade;
            cardMain[1].ForeColor = LevelColor(r.LagLevel);
            cardSub[1].Text = string.Format(
                "패킷 지터(Jitter): 평균 {0:F3} ms  |  중앙값 {1:F3} ms  |  P99 {2:F3} ms\r\n" +
                "이동 중 최악 정지(Max Stall): {3:F2} ms  |  P99.9 간격: {4:F3} ms\r\n" +
                "※ 물리 절대 인풋렉(LDAT)이 아닌 PC 수신 패킷 간격 변동폭입니다.",
                r.MeanJitterMs, r.P50JitterMs, r.P99JitterMs, r.WorstStallMs, r.P999DtMs);

            // 카드 3: 이동 중 끊김·버스트·OS합산(참고)
            cardMain[2].Text = r.SensorSummary;
            cardMain[2].ForeColor = LevelColor(r.SensorLevel);
            cardSub[2].Text = string.Format(
                "이동 중 끊김(Stall): {0}회  |  버퍼 몰아치기(Burst): {1}회  |  사격 정지: {2}회\r\n" +
                "OS 패킷 합산(참고): {3}회  |  방향 이탈 급변(X/Y): {4} / {5}회\r\n" +
                "축 급반전: {6}회  |  정지 후 급변: {7}회  |  (0,0) 드롭: {8}회",
                r.StallCount, r.StallBurstCount, r.SprayFreezeCount,
                r.OsCoalesceSpikeCount, r.XSpikeCount, r.YSpikeCount,
                r.SignFlipCount, r.WakeJumpCount, r.ZeroDropCount);

            // 카드 4: 클릭 채터링·버튼 상태(참고)
            cardMain[3].Text = r.ClickSummary;
            cardMain[3].ForeColor = LevelColor(r.ClickLevel);
            string holdTxt = r.MinLeftHoldMs > 0
                ? string.Format("좌클릭 유지 최소/중앙: {0:F1} / {1:F1} ms", r.MinLeftHoldMs, r.MedLeftHoldMs)
                : "좌클릭 유지시간: 샘플 없음";
            cardSub[3].Text = string.Format(
                "총 클릭 (좌/우/휠): {0} / {1} / {2}회 (휠 스크롤 {3}회)\r\n" +
                "채터링/더블클릭 의심: {4}회  |  상태 불일치: {5}회  |  휠-미들 오입력: {6}회\r\n" +
                "{7} (※ 물리 클릭 씹힘은 S/W 감지 불가)",
                r.LeftClicks, r.RightClicks, r.MiddleClicks, r.WheelEvents,
                r.ClickChatterCount, r.ClickStateErrCount, r.WheelMidBugCount, holdTxt);

            chartPanel.SetResult(r);
            PopulateAnomalyGrid();
            txtReport.Text = r.FullReportText;
        }

        private void PopulateAnomalyGrid()
        {
            gridAnom.Rows.Clear();
            if (currentResult == null) return;
            int filterIdx = cmbFilter.SelectedIndex;

            for (int i = 0; i < currentResult.Anomalies.Count; i++)
            {
                AnomalyEvent a = currentResult.Anomalies[i];
                if (filterIdx == 1 && a.Severity != "심각") continue;
                if (filterIdx == 2 && a.Severity != "주의") continue;
                if (filterIdx == 3 && a.Severity != "참고") continue;

                int rowIdx = gridAnom.Rows.Add(
                    string.Format("{0:F3} s", a.TimeSec),
                    a.Severity,
                    a.Category,
                    a.ValueText,
                    a.Detail);

                if (a.Severity == "심각")
                    gridAnom.Rows[rowIdx].DefaultCellStyle.ForeColor = Color.FromArgb(255, 130, 125);
                else if (a.Severity == "주의")
                    gridAnom.Rows[rowIdx].DefaultCellStyle.ForeColor = Color.FromArgb(245, 200, 95);
                else if (a.Severity == "참고")
                    gridAnom.Rows[rowIdx].DefaultCellStyle.ForeColor = Color.FromArgb(145, 195, 255);
            }
        }

        private void OnSaveReportClick(object sender, EventArgs e)
        {
            if (currentResult == null)
            {
                MessageBox.Show("저장할 분석 결과가 없습니다.", "안내", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            using (SaveFileDialog sfd = new SaveFileDialog())
            {
                sfd.Filter = "텍스트 리포트 (*.txt)|*.txt";
                sfd.InitialDirectory = captureDir;
                sfd.FileName = Path.ChangeExtension(currentResult.FileName, null) + "_report.txt";
                if (sfd.ShowDialog() == DialogResult.OK)
                {
                    File.WriteAllText(sfd.FileName, currentResult.FullReportText, Encoding.UTF8);
                    MessageBox.Show("리포트가 저장되었습니다:\n" + sfd.FileName, "저장 완료", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
        }

        private void OnSaveChartClick(object sender, EventArgs e)
        {
            if (currentResult == null)
            {
                MessageBox.Show("저장할 그래프 데이터가 없습니다.", "안내", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            using (SaveFileDialog sfd = new SaveFileDialog())
            {
                sfd.Filter = "PNG 이미지 (*.png)|*.png";
                sfd.InitialDirectory = captureDir;
                sfd.FileName = Path.ChangeExtension(currentResult.FileName, null) + "_chart.png";
                if (sfd.ShowDialog() == DialogResult.OK)
                {
                    using (Bitmap bmp = chartPanel.RenderToBitmap(1500, 1050))
                    {
                        bmp.Save(sfd.FileName, System.Drawing.Imaging.ImageFormat.Png);
                    }
                    MessageBox.Show("그래프 이미지가 저장되었습니다:\n" + sfd.FileName, "저장 완료", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
        }

        // 상태가 실제로 바뀔 때만 컨트롤 색상을 갱신해 60Hz 루프에서도 불필요한 UI 리페인트 방지
        private void UpdateButtonLamps(int l, int r, int m)
        {
            if (shownLampL != l)
            {
                shownLampL = l;
                lblBtnL.BackColor = l == 1 ? AccentGreen : Color.FromArgb(45, 52, 66);
                lblBtnL.ForeColor = l == 1 ? Color.White : TextMuted;
            }
            if (shownLampR != r)
            {
                shownLampR = r;
                lblBtnR.BackColor = r == 1 ? AccentBlue : Color.FromArgb(45, 52, 66);
                lblBtnR.ForeColor = r == 1 ? Color.White : TextMuted;
            }
            if (shownLampM != m)
            {
                shownLampM = m;
                lblBtnM.BackColor = m == 1 ? AccentAmber : Color.FromArgb(45, 52, 66);
                lblBtnM.ForeColor = m == 1 ? Color.White : TextMuted;
            }
        }

        private void OnUiTimerTick(object sender, EventArgs e)
        {
            uiTickCounter++;
            long nowTicks = Stopwatch.GetTimestamp();

            // 1) L/R/M 램프 및 좌표는 매 틱(16ms, 60Hz) 즉시 갱신 + 40ms 래치 적용으로 광클 누락 방지
            List<double> dtsCopy = null;
            int snapDx, snapDy, snapL, snapR, snapM, snapStalls;
            long snapPkts;
            lock (liveLock)
            {
                if (liveActiveDts.Count >= 3) dtsCopy = new List<double>(liveActiveDts);
                snapDx = liveDx; snapDy = liveDy;
                snapL = (liveLeft == 1 || nowTicks <= latchLeftUntilTicks) ? 1 : 0;
                snapR = (liveRight == 1 || nowTicks <= latchRightUntilTicks) ? 1 : 0;
                snapM = (liveMid == 1 || nowTicks <= latchMidUntilTicks) ? 1 : 0;
                snapStalls = liveStalls;
                snapPkts = packetCount;
            }

            if (isPollingTest || isRecording || isDragPacketTest)
            {
                UpdateButtonLamps(snapL, snapR, snapM);
                lblLiveDelta.Text = string.Format("dx:{0,5:+0;-0;0}  dy:{1,5:+0;-0;0}", snapDx, snapDy);
            }

            // 드래그 풀림 테스트 패널 갱신 (탭이 보일 때 60Hz 부드러운 궤적 리페인트)
            if (dragPanel != null && (isDragPacketTest || isRecording || (tabs != null && tabs.SelectedTab == tabDragPage)))
            {
                bool dragTabVisible = (tabs != null && tabDragPage != null && tabs.SelectedTab == tabDragPage);
                dragPanel.TickRefresh(dragTabVisible);
            }

            // 2) 폴링 그래프/히스토리는 5틱마다(~80ms) 갱신해 CPU 점유 최소화
            bool slowTick = (uiTickCounter % 5 == 0);
            if ((isPollingTest || isRecording) && slowTick)
            {
                bool pollTabVisible = (tabs == null || tabPollPage == null || tabs.SelectedTab == tabPollPage);
                if (activeUseUsbDirect && usbSession != null)
                {
                    pollingPanel.SetDiagNotice(usbSession.GetDiagnosticSummary());
                }
                else
                {
                    pollingPanel.SetDiagNotice("");
                }
                pollingPanel.TickRefresh(pollTabVisible);
            }

            if (!slowTick && !isRecording) return;

            double liveWinHz, liveWinDt;
            bool liveFresh;
            pollingPanel.GetLiveMetrics(out liveWinHz, out liveWinDt, out liveFresh);

            if (!isRecording)
            {
                if (isPollingTest && slowTick)
                {
                    if (liveFresh && liveWinHz > 0.0)
                    {
                        int est = (int)Math.Round(liveWinHz);
                        lblLiveHz.Text = string.Format("{0}: {1} Hz ({2:F3}ms)", activeUseUsbDirect ? "USB실측" : "실측", est, liveWinDt);
                    }
                    else
                    {
                        lblLiveHz.Text = activeUseUsbDirect ? "USB실측: 대기 중" : "실측: 대기 중";
                    }
                }
                return;
            }

            double elapsedSec = (nowTicks - startTicks) / (double)Stopwatch.Frequency;
            if (targetDurationSec > 0)
            {
                double rem = targetDurationSec - elapsedSec;
                if (rem <= 0)
                {
                    StopAndAnalyze();
                    return;
                }
                if (slowTick)
                {
                    int m = (int)(rem / 60);
                    int s = (int)(rem % 60);
                    lblLiveTimer.Text = string.Format("● 기록 중 (남음 {0:D2}:{1:D2})", m, s);
                }
            }
            else if (slowTick)
            {
                int m = (int)(elapsedSec / 60);
                int s = (int)(elapsedSec % 60);
                lblLiveTimer.Text = string.Format("● 기록 중 (경과 {0:D2}:{1:D2})", m, s);
            }

            if (slowTick)
            {
                bool isFg = activeUseUsbDirect || (NativeMethods.GetForegroundWindow() == this.Handle);
                if (liveFresh && liveWinHz > 0.0)
                {
                    liveEffHz = (int)Math.Round(liveWinHz);
                    if (!isFg && selectedHz >= 500 && liveWinDt >= 6.5 && liveWinDt <= 9.5)
                        lblLiveHz.Text = "OS 백그라운드 125Hz";
                    else
                        lblLiveHz.Text = string.Format("{0}: {1} Hz ({2:F3}ms)", activeUseUsbDirect ? "USB실측" : "실측", liveEffHz, liveWinDt);
                }
                else if (dtsCopy != null && !liveFresh)
                {
                    lblLiveHz.Text = activeUseUsbDirect ? "USB실측: 대기 중" : "실측: 대기 중";
                }
                else
                {
                    lblLiveHz.Text = "실측: 대기 중";
                }

                lblLiveCount.Text = string.Format("패킷: {0:N0}", snapPkts);
                lblLiveAnom.Text = string.Format("실시간 끊김 감지: {0}회", snapStalls);
                lblLiveAnom.ForeColor = snapStalls > 0 ? AccentRed : AccentGreen;
            }
        }

        protected override void WndProc(ref Message m)
        {
            if ((isRecording || isPollingTest || isDragPacketTest) && !activeUseUsbDirect && m.Msg == NativeMethods.WM_INPUT)
            {
                uint size = 256;
                uint res = NativeMethods.GetRawInputData(m.LParam, NativeMethods.RID_INPUT, rawBuffer, ref size, rawHeaderSize);
                if (res != 0xFFFFFFFF && res >= rawHeaderSize + 20)
                {
                    uint dwType = (uint)Marshal.ReadInt32(rawBuffer, 0);
                    if (dwType == NativeMethods.RIM_TYPEMOUSE)
                    {
                        int off = (int)rawHeaderSize;
                        ushort flags = (ushort)Marshal.ReadInt16(rawBuffer, off + 4);
                        short btnData = Marshal.ReadInt16(rawBuffer, off + 6);
                        int dx = Marshal.ReadInt32(rawBuffer, off + 12);
                        int dy = Marshal.ReadInt32(rawBuffer, off + 16);

                        // 버튼 상태를 비트마스크로 즉시 인코딩 + DOWN 엣지 40ms 시각 래치
                        long btnTicks = Stopwatch.GetTimestamp();
                        long btnLatch = (Stopwatch.Frequency * 40L) / 1000L;
                        byte evMask = 0;
                        if ((flags & NativeMethods.RI_MOUSE_LEFT_BUTTON_DOWN) != 0) { liveLeft = 1; latchLeftUntilTicks = btnTicks + btnLatch; evMask |= 1; }
                        if ((flags & NativeMethods.RI_MOUSE_LEFT_BUTTON_UP) != 0) { liveLeft = 0; evMask |= 2; }
                        if ((flags & NativeMethods.RI_MOUSE_RIGHT_BUTTON_DOWN) != 0) { liveRight = 1; latchRightUntilTicks = btnTicks + btnLatch; evMask |= 4; }
                        if ((flags & NativeMethods.RI_MOUSE_RIGHT_BUTTON_UP) != 0) { liveRight = 0; evMask |= 8; }
                        if ((flags & NativeMethods.RI_MOUSE_MIDDLE_BUTTON_DOWN) != 0) { liveMid = 1; latchMidUntilTicks = btnTicks + btnLatch; evMask |= 16; }
                        if ((flags & NativeMethods.RI_MOUSE_MIDDLE_BUTTON_UP) != 0) { liveMid = 0; evMask |= 32; }

                        int wheel = ((flags & NativeMethods.RI_MOUSE_WHEEL) != 0) ? (int)btnData : 0;

                        if (dx != 0 || dy != 0 || evMask != 0 || wheel != 0)
                        {
                            long nowTicks = Stopwatch.GetTimestamp();
                            if (lastPacketTicks > 0)
                            {
                                double dt = (nowTicks - lastPacketTicks) * ticksToUs / 1000.0;
                                lastDtMs = dt;
                                if (dx != 0 || dy != 0)
                                {
                                    bool isFg = (NativeMethods.GetForegroundWindow() == this.Handle);
                                    pollingPanel.FeedPacket(dt, isFg);
                                    if (dt >= 0.05 && dt <= 25.0)
                                    {
                                        liveActiveDts.Enqueue(dt);
                                        if (liveActiveDts.Count > 40) liveActiveDts.Dequeue();
                                    }
                                }
                                if (isRecording && dt >= 25.0 && dt <= 500.0 && evMask == 0 &&
                                    (prevLiveDx * dx + prevLiveDy * dy) > 0 &&
                                    (Math.Abs(prevLiveDx) >= 4 || Math.Abs(prevLiveDy) >= 4) &&
                                    (Math.Abs(dx) >= 4 || Math.Abs(dy) >= 4))
                                {
                                    liveStalls++;
                                }
                                prevLiveDx = dx;
                                prevLiveDy = dy;
                            }
                            lastPacketTicks = nowTicks;
                            liveDx = dx;
                            liveDy = dy;

                            if ((isDragPacketTest || isRecording) && dragPanel != null)
                            {
                                long refTicks = isRecording ? startTicks : dragStartTicks;
                                long dUs = (long)((nowTicks - refTicks) * ticksToUs);
                                dragPanel.FeedPacketEvent(dUs, dx, dy, evMask);
                            }

                            if (isRecording)
                            {
                                long elapsedUs = (long)((nowTicks - startTicks) * ticksToUs);
                                packetCount++;
                                secPackets++;

                                RawLogEntry entry;
                                entry.ElapsedUs = elapsedUs;
                                entry.Dx = dx;
                                entry.Dy = dy;
                                entry.Left = (byte)liveLeft;
                                entry.Right = (byte)liveRight;
                                entry.Mid = (byte)liveMid;
                                entry.EvMask = evMask;
                                entry.Wheel = wheel;

                                lock (queueLock)
                                {
                                    writeQueue.Enqueue(entry);
                                }
                            }
                        }
                    }
                }
                return;
            }
            base.WndProc(ref m);
        }

        private static string AppendEv(string cur, string add)
        {
            return cur.Length == 0 ? add : (cur + "|" + add);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (isPollingTest || isDragPacketTest)
            {
                isPollingTest = false;
                isDragPacketTest = false;
                StopSelectedInput();
                uiTimer.Stop();
            }
            if (isRecording)
            {
                isRecording = false;
                StopSelectedInput();
                uiTimer.Stop();
                writerStop = true;
                if (writerThread != null && writerThread.IsAlive) writerThread.Join(2000);
            }
            UsbPcapDiscovery.ReleaseProfiles();
            if (rawBuffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(rawBuffer);
                rawBuffer = IntPtr.Zero;
            }
            base.OnFormClosing(e);
        }

        [STAThread]
        public static void Main()
        {
            try
            {
                try { NativeMethods.SetProcessDPIAware(); } catch { }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += delegate(object s, ThreadExceptionEventArgs args)
                {
                    MessageBox.Show("실행 중 오류가 발생했습니다:\r\n\r\n" + args.Exception.ToString(), "MouseAnalyzer Pro 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
                };
                AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs args)
                {
                    MessageBox.Show("치명적 오류가 발생했습니다:\r\n\r\n" + args.ExceptionObject.ToString(), "MouseAnalyzer Pro 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
                };
                Application.Run(new MainForm());
            }
            catch (Exception ex)
            {
                MessageBox.Show("프로그램 시작 실패:\r\n\r\n" + ex.ToString(), "MouseAnalyzer Pro 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }
}
