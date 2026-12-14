---
title: "IoIsFileOriginRemote"
ko: "파일 원본의 원격 여부 확인"
kind: function
summary: "IoIsFileOriginRemote 루틴은 주어진 파일 객체가 원격 생성 요청에 대한 것인지 확인한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioisfileoriginremote"
---

## 공식 설명

> The IoIsFileOriginRemote routine determines whether a given file object is for a remote create request.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | This routine is available on Microsoft Windows XP and later. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | Pointer to a file object for the file. |  |

## 반환값

IoIsFileOriginRemote returns TRUE if the file object was created to satisfy a remote create request, otherwise FALSE.

## 출처

- Microsoft Learn: [IoIsFileOriginRemote](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioisfileoriginremote)
