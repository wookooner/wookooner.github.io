---
title: "PsGetThreadCreateTime"
ko: "스레드 생성 시각 조회"
kind: function
summary: "이 루틴은 주어진 스레드의 생성 시각을 가져온다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetthreadcreatetime"
---

## 공식 설명

> This routine retrieves the creation time of a given thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1507 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Thread` | in | A pointer to an executive thread object structure (ETHREAD) for which to get the creation time. |  |

## 반환값

Returns a long long integer that represents the thread's creation time in 100-nanosecond intervals since January 1, 1601.

## 출처

- Microsoft Learn: [PsGetThreadCreateTime](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetthreadcreatetime)
