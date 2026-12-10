---
title: "PID"
ko: "프로세스 ID"
kind: concept
aliases: ["Process ID", "프로세스 ID", "UniqueProcessId", "CLIENT_ID"]
summary: "프로세스를 구분하는 번호. 커널에서는 EPROCESS.UniqueProcessId에 있고, 스레드 ID와 묶어 CLIENT_ID로 다닌다. 재사용되는 번호라 보안 판단의 근거로는 약하다."
defined_in: 'EPROCESS.UniqueProcessId 필드, CLIENT_ID 구조체 (UniqueProcess, UniqueThread)'
related: ["[[EPROCESS]]", "[[PsGetCurrentProcess]]", "[[HANDLE_TABLE]]", "[[GetNamedPipeClientProcessId]]", "[[TOKEN]]", "[[PsLookupProcessByProcessId]]"]
status: draft
---

## 어떻게 쓰이나

- PID·TID는 커널의 CID 핸들 테이블(`PspCidTable`)에서 나오기 때문에 4의 배수다. → [[HANDLE_TABLE]]
- 커널에서 PID로 EPROCESS를 찾을 때는 [[PsLookupProcessByProcessId]]를 쓴다. 참조 카운트를 올리므로 다 쓰면 `ObDereferenceObject`로 내린다.

## 헷갈리는 점

- 프로세스가 끝나면 번호가 재사용된다. PID만 믿고 판단하면 그사이 다른 프로세스로 바뀌는 경쟁 조건이 생길 수 있다. 신원 확인은 핸들이나 [[TOKEN|토큰]]으로 한다.
- 이름 있는 파이프의 클라이언트 PID처럼 다른 구성요소가 알려 주는 PID는 위조될 수 있다. → [[GetNamedPipeClientProcessId]]

## 확인 방법

- WinDbg `!process 0 0` 의 `Cid` 값
- `dt nt!_EPROCESS UniqueProcessId`
