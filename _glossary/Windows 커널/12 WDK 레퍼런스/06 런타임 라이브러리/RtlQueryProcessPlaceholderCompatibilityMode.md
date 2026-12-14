---
title: "RtlQueryProcessPlaceholderCompatibilityMode"
ko: "프로세스 플레이스홀더 호환 모드 조회"
kind: function
summary: "RtlQueryProcessPlaceholderCompatibilityMode는 현재 프로세스의 플레이스홀더 호환성 모드를 반환한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlQueryThreadPlaceholderCompatibilityMode]]", "[[RtlSetProcessPlaceholderCompatibilityMode]]", "[[RtlSetThreadPlaceholderCompatibilityMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlqueryprocessplaceholdercompatibilitymode"
---

## 공식 설명

> RtlQueryProcessPlaceholderCompatibilityMode returns the placeholder compatibility mode for the current process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 라이브러리 | NtosKrnl.exe |
| 최소 지원 | Windows 10 (Version 1803) |

## 반환값

This function returns the process's placeholder compatibility mode (PHCM_xxx), or a negative value on error (PCHM_ERROR_xxx).

## 출처

- Microsoft Learn: [RtlQueryProcessPlaceholderCompatibilityMode](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlqueryprocessplaceholdercompatibilitymode)
