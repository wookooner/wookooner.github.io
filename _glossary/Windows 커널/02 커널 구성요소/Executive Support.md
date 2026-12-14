---
title: "Executive Support"
ko: "Executive 지원 라이브러리"
kind: component
aliases: ["Executive Support Library", "Executive 지원", "Ex 루틴"]
summary: "실행부(Executive)가 드라이버에 주는 공통 서비스 묶음. 루틴 이름이 Ex로 시작한다 — 풀 할당, ERESOURCE·fast mutex, lookaside 리스트, 콜백 객체, run-down 보호, EX_TIMER 등."
defined_in: "ntoskrnl.exe · Ex* 루틴 (wdm.h / ntddk.h / ntifs.h)"
related: ["[[Executive]]", "[[ntoskrnl.exe]]", "[[ERESOURCE]]", "[[EX_PUSH_LOCK]]", "[[ExAllocatePool2]]", "[[Run-Time Library]]"]
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/kernel/windows-kernel-mode-executive-support-library"
---

## 공식 설명

> The Windows operating system uses the term *executive layer* to refer to kernel-mode components that provide a variety of services to device drivers, including: Object management, Memory management, Process and thread management, Input/output management, Configuration management

> However, routines that are grouped together as a generic interface to the Executive Library are usually prefixed with "**Ex**", for example, **ExCreatePool**.

> Note that the executive layer components are part of Ntoskrnl.exe, but that drivers and the HAL are not part of the executive layer.

## 어떤 루틴이 여기 속하나 (맵의 "Executive 지원" 줄)

- 풀 메모리: [[ExAllocatePool2]], [[ExFreePoolWithTag]] — 풀은 메모리 관리자 영역이지만 할당 API는 `Ex` 접두사다.
- 읽기/쓰기 락: [[ERESOURCE]] — [[ExInitializeResourceLite]] → [[ExAcquireResourceExclusiveLite]] / [[ExAcquireResourceSharedLite]] → [[ExReleaseResourceLite]].
- Fast mutex: [[ExInitializeFastMutex]] → [[ExAcquireFastMutex]] → [[ExReleaseFastMutex]].
- Lookaside 리스트: [[ExInitializeNPagedLookasideList]] → [[ExAllocateFromNPagedLookasideList]] / [[ExFreeToNPagedLookasideList]].
- 콜백 객체: [[ExCreateCallback]] → [[ExRegisterCallback]] → [[ExNotifyCallback]].
- Run-down 보호: [[ExInitializeRundownProtection]] → [[ExAcquireRundownProtection]] / [[ExReleaseRundownProtection]] → [[ExWaitForRundownProtectionRelease]].
- 고해상도 타이머: [[ExAllocateTimer]] → [[ExSetTimer]] → [[ExDeleteTimer]].

시나리오 목록의 "Executive 지원" 섹션에서 각 흐름을 공식 문서 인용과 함께 재생할 수 있다.

## 출처

- Microsoft Learn: [Windows Kernel-Mode Executive Support Library](https://learn.microsoft.com/windows-hardware/drivers/kernel/windows-kernel-mode-executive-support-library)
