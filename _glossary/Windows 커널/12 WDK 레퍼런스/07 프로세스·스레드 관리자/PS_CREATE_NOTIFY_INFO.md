---
title: "PS_CREATE_NOTIFY_INFO"
ko: "프로세스 생성 알림 정보"
kind: struct
summary: "PS_CREATE_NOTIFY_INFO 구조체는 새로 생성된 프로세스에 대한 정보를 제공한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[PsSetCreateProcessNotifyRoutine]]", "[[PsSetCreateProcessNotifyRoutineEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_ps_create_notify_info"
---

## 공식 설명

> The PS_CREATE_NOTIFY_INFO structure provides information about a newly created process.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |

## 필드

- [[PS_CREATE_NOTIFY_INFO.Size|Size]] — 구조체 크기
- [[PS_CREATE_NOTIFY_INFO.Flags|Flags]] — 예약됨
- [[PS_CREATE_NOTIFY_INFO.FileOpenNameAvailable|FileOpenNameAvailable]] — 열린 파일 이름 사용 가능 여부
- [[PS_CREATE_NOTIFY_INFO.IsSubsystemProcess|IsSubsystemProcess]] — 서브시스템 프로세스 여부
- [[PS_CREATE_NOTIFY_INFO.Reserved|Reserved]] — 시스템 예약
- [[PS_CREATE_NOTIFY_INFO.ParentProcessId|ParentProcessId]] — 부모 프로세스 ID
- [[PS_CREATE_NOTIFY_INFO.CreatingThreadId|CreatingThreadId]] — 생성 스레드 ID
- [[PS_CREATE_NOTIFY_INFO.FileObject|FileObject]] — 실행 파일 객체
- [[PS_CREATE_NOTIFY_INFO.ImageFileName|ImageFileName]] — 실행 파일 이름
- [[PS_CREATE_NOTIFY_INFO.CommandLine|CommandLine]] — 프로세스 명령줄
- [[PS_CREATE_NOTIFY_INFO.CreationStatus|CreationStatus]] — 프로세스 생성 상태

## 출처

- Microsoft Learn: [PS_CREATE_NOTIFY_INFO](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_ps_create_notify_info)
