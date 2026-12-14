---
title: "IoValidateDeviceIoControlAccess"
ko: "장치 제어 접근 권한 확인"
kind: "function"
aliases: []
summary: "IRP에 대해 특정 장치 제어 요청을 처리하는 데 필요한 접근 권한을 확인한다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

IRP에 대해 특정 장치 제어 요청을 처리하는 데 필요한 접근 권한을 확인한다.

## 헷갈리는 점

권한 검사와 입력 데이터 내용 검증은 별개다.

## 확인 방법

[Driver security checklist - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/driver-security-checklist)에서 `IoValidateDeviceIoControlAccess` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iovalidatedeviceiocontrolaccess).

## 공식 레퍼런스 (Microsoft Learn)

> For more information, see the WdmlibIoValidateDeviceIoControlAccess function.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 and later versions of Windows. Drivers that must also work for Windows 2000 and Windows XP can instead link to Wdmsec.lib to use this routine. (The Wdmsec.lib library first shipped with the Windows XP Service Pack 1 [SP1] and Windows Server 2003 editions of the Driver Development Kit [DDK] and now ships with the Windows Driver Kit [WDK].) |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | For more information, see the WdmlibIoValidateDeviceIoControlAccess function. |  |
| `RequiredAccess` | in | For more information, see the WdmlibIoValidateDeviceIoControlAccess function. |  |

### 반환값

For more information, see the WdmlibIoValidateDeviceIoControlAccess function.

### 출처

- Microsoft Learn: [IoValidateDeviceIoControlAccess](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iovalidatedeviceiocontrolaccess)
