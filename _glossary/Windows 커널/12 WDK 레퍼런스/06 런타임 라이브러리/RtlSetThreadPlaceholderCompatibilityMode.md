---
title: "RtlSetThreadPlaceholderCompatibilityMode"
ko: "스레드 플레이스홀더 호환 모드 설정"
kind: function
summary: "RtlSetThreadPlaceholderCompatibilityMode는 현재 스레드의 플레이스홀더 호환성 모드를 설정한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlQueryProcessPlaceholderCompatibilityMode]]", "[[RtlQueryThreadPlaceholderCompatibilityMode]]", "[[RtlSetProcessPlaceholderCompatibilityMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetthreadplaceholdercompatibilitymode"
---

## 공식 설명

> RtlSetThreadPlaceholderCompatibilityMode sets the placeholder compatibility mode for the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 10, version 1709. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mode` | in | Specifies the placeholder compatibility mode to set. |  |

## 반환값

Returns the thread's previous placeholder compatibility mode.

## 출처

- Microsoft Learn: [RtlSetThreadPlaceholderCompatibilityMode](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetthreadplaceholdercompatibilitymode)
