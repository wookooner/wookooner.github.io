---
title: "IoIsFileObjectIgnoringSharing"
ko: "공유 검사 무시 여부 확인"
kind: function
summary: "IoIsFileObjectIgnoringSharing 루틴은 파일 객체가 파일 공유 액세스 검사를 무시하는 옵션으로 설정되어 있는지 확인한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioisfileobjectignoringsharing"
---

## 공식 설명

> The IoIsFileObjectIgnoringSharing routine determines if a file object is set with the option to ignore file sharing access checks.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | This routine is available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` |  |  |  |

## 반환값

TRUE if file sharing access checks are ignored.

## 출처

- Microsoft Learn: [IoIsFileObjectIgnoringSharing](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioisfileobjectignoringsharing)
