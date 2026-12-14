---
title: "RtlQueryThreadPlaceholderCompatibilityMode"
ko: "스레드 플레이스홀더 호환 모드 조회"
kind: function
summary: "RtlQueryThreadPlaceholderCompatibilityMode는 현재 스레드의 플레이스홀더 호환성 모드를 반환한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlQueryProcessPlaceholderCompatibilityMode]]", "[[RtlSetProcessPlaceholderCompatibilityMode]]", "[[RtlSetThreadPlaceholderCompatibilityMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlquerythreadplaceholdercompatibilitymode"
---

## 공식 설명

> RtlQueryThreadPlaceholderCompatibilityMode returns the placeholder compatibility mode for the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 10, version 1709. |

## 반환값

Returns the thread's placeholder compatibility mode.

## 출처

- Microsoft Learn: [RtlQueryThreadPlaceholderCompatibilityMode](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlquerythreadplaceholdercompatibilitymode)
