---
title: "RtlSetProcessPlaceholderCompatibilityMode"
ko: "프로세스 플레이스홀더 호환 모드 설정"
kind: function
summary: "RtlSetProcessPlaceholderCompatibilityMode는 현재 프로세스의 플레이스홀더 호환성 모드를 설정한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlQueryProcessPlaceholderCompatibilityMode]]", "[[RtlQueryThreadPlaceholderCompatibilityMode]]", "[[RtlSetThreadPlaceholderCompatibilityMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetprocessplaceholdercompatibilitymode"
---

## 공식 설명

> RtlSetProcessPlaceholderCompatibilityMode sets the placeholder compatibility mode for the current process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 10 (Version 1803) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mode` |  |  |  |

## 반환값

This function returns the process's previous placeholder compatibility mode (PHCM_xxx), or a negative value on error (PCHM_ERROR_xxx).

## 출처

- Microsoft Learn: [RtlSetProcessPlaceholderCompatibilityMode](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsetprocessplaceholdercompatibilitymode)
