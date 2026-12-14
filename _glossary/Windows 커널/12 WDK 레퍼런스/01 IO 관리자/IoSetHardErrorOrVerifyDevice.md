---
title: "IoSetHardErrorOrVerifyDevice"
ko: "하드 오류 장치 지정"
kind: function
summary: "하위 수준 드라이버가 IoSetHardErrorOrVerifyDevice 루틴을 호출하여 오류가 발생한 이동식 미디어 장치를 식별하면, 파일 시스템 드라이버가 사용자에게 미디어가 유효한지 확인하도록 요청할 수 있다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetharderrororverifydevice"
---

## 공식 설명

> Lower-level drivers call the IoSetHardErrorOrVerifyDevice routine to identify a removable media device that has encountered an error, so that a file system driver can prompt the user to verify that the medium is valid.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | Pointer to the IRP for which the driver encountered a user-induced error. |  |
| `DeviceObject` | in | Pointer to the target device to be verified for the I/O operation. |  |

## 출처

- Microsoft Learn: [IoSetHardErrorOrVerifyDevice](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetharderrororverifydevice)
