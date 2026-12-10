---
title: "시스템 스레드"
ko: "System thread"
kind: concept
aliases: ["System thread", "PsCreateSystemThread", "System worker thread", "IoQueueWorkItem"]
summary: "System 프로세스(PID 4)에 속해 커널 코드만 실행하는 스레드. PreviousMode가 KernelMode라서 이 스레드에서 하는 호출은 검사가 생략된다."
defined_in: "ntoskrnl.exe · PsCreateSystemThread로 생성 (wdm.h)"
related: ["[[System process]]", "[[PreviousMode]]", "[[ETHREAD]]", "[[KeStackAttachProcess]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- 드라이버가 `PsCreateSystemThread`(ProcessHandle = NULL)로 만들거나, 커널 워커 스레드(`IoQueueWorkItem` 등)에서 일이 처리된다.
- 특정 사용자 프로세스의 주소 공간에 붙어 있지 않다. 사용자 버퍼를 만지려면 [[KeStackAttachProcess]] 같은 처리가 필요하다.
- [[PreviousMode]]가 KernelMode → `SeAccessCheck` 같은 권한 검사(SecAC)가 자동 통과된다. → [[SecAC and MemAC]]

## 헷갈리는 점

- 사용자 요청을 시스템 스레드로 넘겨 처리하면 "누가 요청했나" 정보가 사라진다. 예: SMBv2 서버는 시스템 스레드에서 파일을 열어서 `RequestorMode`가 KernelMode다. → [[Access mode mismatch]]
- 사용자 스레드도 시스템 콜 동안 커널 코드를 실행하지만, 그건 시스템 스레드가 아니다(PreviousMode = UserMode).

## 확인 방법

- `!process 0 2 System` → 스레드 목록, `!thread <주소>`.
- `dt nt!_KTHREAD <주소> PreviousMode`
