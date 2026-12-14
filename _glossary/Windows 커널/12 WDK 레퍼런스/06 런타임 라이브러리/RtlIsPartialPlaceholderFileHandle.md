---
title: "RtlIsPartialPlaceholderFileHandle"
ko: "핸들로 플레이스홀더 확인"
kind: function
summary: "RtlIsPartialPlaceholderFileHandle 루틴은 파일 핸들을 기반으로 파일이 알려진 유형의 플레이스홀더인지 판별한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlispartialplaceholderfilehandle"
---

## 공식 설명

> The RtlIsPartialPlaceholderFileHandle routine determines if a file is a known type of placeholder, based on a file handle.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 10, version 1709. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | FileHandle is a handle to the placeholder file whose partial state is to be queried. |  |
| `IsPartialPlaceholder` | out | IsPartialPlaceholder is a pointer to a boolean which is TRUE if the file or directory is a placeholder. |  |

## 반환값

Returns STATUS_SUCCESS if IsPartialPlaceholder is valid and not undefined.

## 출처

- Microsoft Learn: [RtlIsPartialPlaceholderFileHandle](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlispartialplaceholderfilehandle)
