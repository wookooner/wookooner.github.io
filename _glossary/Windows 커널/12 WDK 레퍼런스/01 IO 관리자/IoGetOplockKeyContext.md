---
title: "IoGetOplockKeyContext"
ko: "oplock 키 컨텍스트 조회"
kind: function
summary: "IoGetOplockKeyContext 루틴은 파일 객체의 대상 oplock 키 컨텍스트를 반환한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[I/O Manager]]"
related: ["[[IoGetOplockKeyContextEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetoplockkeycontext"
---

## 공식 설명

> The IoGetOplockKeyContext routine returns a target oplock key context for a file object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | Ntoskrnl.lib |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` |  |  |  |

## 반환값

A pointer to an OPLOCK_KEY_ECP_CONTEXT structure containing the target oplock key for *FileObject*.

## 출처

- Microsoft Learn: [IoGetOplockKeyContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetoplockkeycontext)
