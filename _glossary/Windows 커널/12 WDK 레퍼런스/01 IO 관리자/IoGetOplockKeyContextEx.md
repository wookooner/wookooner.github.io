---
title: "IoGetOplockKeyContextEx"
ko: "oplock 키 컨텍스트 조회(확장)"
kind: function
summary: "IoGetOplockKeyContextEx 루틴은 파일 객체의 이중 oplock 키 컨텍스트를 반환한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[IoGetOplockKeyContext]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetoplockkeycontextex"
---

## 공식 설명

> The IoGetOplockKeyContextEx routine returns a dual oplock key context for a file object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | The IoGetOplockKeyContextEx routine is available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` |  |  |  |

## 반환값

A pointer to an OPLOCK_KEY_CONTEXT structure containing the parent and target oplock keys for *FileObject*.

## 출처

- Microsoft Learn: [IoGetOplockKeyContextEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetoplockkeycontextex)
