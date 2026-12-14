---
title: "IoRaiseHardError"
ko: "하드 오류 대화 상자 표시"
kind: function
summary: "IoRaiseHardError 루틴은 장치 I/O 오류가 발생했음을 사용자에게 경고하는 대화 상자를 표시하며, 이는 물리 장치가 고장 나고 있음을 나타낼 수 있다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[IoGetRelatedDeviceObject]]", "[[IoSetHardErrorOrVerifyDevice]]", "[[IoSetThreadHardErrorMode]]", "[[KeEnterCriticalRegion]]", "[[KeLeaveCriticalRegion]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioraiseharderror"
---

## 공식 설명

> The IoRaiseHardError routine causes a dialog box to appears that warns the user that a device I/O error has occurred, which might indicate that a physical device is failing.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | Pointer to the IRP that failed because of a device I/O error. |  |
| `Vpb` | in, optional | Pointer to the volume parameter block (VPB), if any, for the mounted file object. |  |
| `RealDeviceObject` | in | Pointer to the device object that represents the physical device on which the I/O operation failed. |  |

## 출처

- Microsoft Learn: [IoRaiseHardError](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioraiseharderror)
