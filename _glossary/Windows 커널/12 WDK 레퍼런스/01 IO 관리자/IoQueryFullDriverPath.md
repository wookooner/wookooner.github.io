---
title: "IoQueryFullDriverPath"
ko: "드라이버 전체 경로 조회"
kind: function
summary: "IoQueryFullDriverPath 루틴은 지정한 드라이버 객체에 대해 로드된 바이너리 파일의 전체 경로 이름을 가져온다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[DRIVER_OBJECT]]", "[[UNICODE_STRING]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioqueryfulldriverpath"
---

## 공식 설명

> The IoQueryFullDriverPath routine retrieves the full path name of the binary file that is loaded for the specified driver object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8.1. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | A pointer to a DRIVER_OBJECT structure. | [[DRIVER_OBJECT]] |
| `FullPath` | out | A pointer to a caller-allocated UNICODE_STRING structure. | [[UNICODE_STRING]] |

## 반환값

IoQueryFullDriverPath returns STATUS_SUCCESS if the call successfully fetches the path name.

## 출처

- Microsoft Learn: [IoQueryFullDriverPath](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioqueryfulldriverpath)
