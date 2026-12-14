---
title: "IoSetFileOrigin"
ko: "파일 원본 설정"
kind: function
summary: "IoSetFileOrigin 루틴은 주어진 파일 객체가 원격 생성 요청에 대한 것인지 여부를 지정한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetfileorigin"
---

## 공식 설명

> The IoSetFileOrigin routine specifies whether a given file object is for a remote create request.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | This routine is available on Microsoft Windows XP and later. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | Pointer to the file object. |  |
| `Remote` | in | Set to TRUE to set the FO_REMOTE_ORIGIN flag on the file object, FALSE to clear it. |  |

## 반환값

If the FO_REMOTE_ORIGIN flag on the file object is not already set (or cleared) as specified by the Remote parameter, IoSetFileOrigin sets or clears the flag as appropriate and returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [IoSetFileOrigin](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetfileorigin)
