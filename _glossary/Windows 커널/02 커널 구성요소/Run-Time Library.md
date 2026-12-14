---
title: "Run-Time Library"
ko: "런타임 라이브러리 (RTL)"
kind: component
aliases: ["RTL", "Kernel-Mode Run-Time Library", "런타임 라이브러리", "Rtl 루틴"]
summary: "여러 커널 구성요소가 함께 쓰는 유틸리티 루틴 묶음. 이름이 대부분 Rtl로 시작한다 — 문자열(UNICODE_STRING), 메모리 복사·비교, 레지스트리 질의 헬퍼, 일반 테이블, 비트맵 등."
defined_in: "ntoskrnl.exe · Rtl* 루틴 (wdm.h / ntddk.h / ntifs.h)"
related: ["[[ntoskrnl.exe]]", "[[RtlInitUnicodeString]]", "[[UNICODE_STRING]]", "[[RtlCopyMemory]]", "[[LIST_ENTRY]]", "[[Executive Support]]"]
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/kernel/windows-kernel-mode-run-time-library"
---

## 공식 설명

> Windows provides a set of common utility routines needed by various kernel-mode components. For example, **RtlCheckRegistryKey** is used to see if a given key is in the registry.

> Most of the run-time library (RTL) routines are prefixed with the letters "**Rtl**"

> Note that safe string library routines are also usually prefixed by "**Rtl**" but are not part of the run-time library (RTL).

## 어떤 루틴이 여기 속하나 (맵의 "Executive 지원 · 런타임 라이브러리" 줄)

- 문자열: [[RtlInitUnicodeString]], [[RtlCopyUnicodeString]], [[RtlCompareUnicodeString]], [[RtlEqualUnicodeString]] — 대상 구조체는 [[UNICODE_STRING]].
- 메모리: [[RtlCopyMemory]], [[RtlZeroMemory]], [[RtlSecureZeroMemory]].
- 레지스트리 헬퍼: [[RtlQueryRegistryValues]], [[RtlCheckRegistryKey]].
- 자료구조: [[RtlInitializeGenericTableAvl]], 이중 연결 리스트 [[LIST_ENTRY]] ([[InitializeListHead]], [[InsertTailList]], [[RemoveEntryList]]).

## 출처

- Microsoft Learn: [Windows Kernel-Mode Run-Time Library](https://learn.microsoft.com/windows-hardware/drivers/kernel/windows-kernel-mode-run-time-library)
