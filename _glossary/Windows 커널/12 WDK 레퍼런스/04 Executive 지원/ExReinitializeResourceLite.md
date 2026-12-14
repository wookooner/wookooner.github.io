---
title: "ExReinitializeResourceLite"
ko: "리소스 재초기화"
kind: function
summary: "ExReinitializeResourceLite 루틴은 기존 리소스 변수를 다시 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreinitializeresourcelite"
---

## 공식 설명

> The ExReinitializeResourceLite routine reinitializes an existing resource variable.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | in, out | A pointer to the caller-supplied resource variable to be reinitialized. |  |

## 반환값

ExReinitializeResourceLite returns STATUS_SUCCESS.

## 출처

- Microsoft Learn: [ExReinitializeResourceLite](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreinitializeresourcelite)
