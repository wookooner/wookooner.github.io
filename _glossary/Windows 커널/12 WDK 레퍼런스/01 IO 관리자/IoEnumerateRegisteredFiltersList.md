---
title: "IoEnumerateRegisteredFiltersList"
ko: "등록된 필터 목록 열거"
kind: function
summary: "IoEnumerateRegisteredFiltersList 루틴은 시스템에 등록된 파일 시스템 필터 드라이버를 열거한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IoRegisterFsRegistrationChange]]", "[[ObDereferenceObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioenumerateregisteredfilterslist"
---

## 공식 설명

> The IoEnumerateRegisteredFiltersList routine enumerates the file system filter drivers that have registered with the system.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Update Rollup for Windows 2000 SP4; Windows Server 2003 SP1 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObjectList` | out | A pointer to a caller-allocated array that receives the driver object pointers. |  |
| `DriverObjectListSize` | in | Size, in bytes, of the *DriverObjectList* array. |  |
| `ActualNumberDriverObjects` | out | Actual number of driver objects found. |  |

## 반환값

IoEnumerateRegisteredFiltersList can return one of the following: | Return code | Description | | ----------- | ----------- | | STATUS_SUCCESS | The call to IoEnumerateRegisteredFiltersList was successful. | | STATUS_BUFFER_TOO_SMALL | The array at *DriverObjectList* is too small to hold the…

## 출처

- Microsoft Learn: [IoEnumerateRegisteredFiltersList](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioenumerateregisteredfilterslist)
