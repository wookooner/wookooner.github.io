---
title: "STATUS_PENDING"
ko: "요청 보류 상태"
kind: constant
aliases: []
summary: "요청을 아직 끝내지 못했고 나중에 완료하겠다는 뜻의 NTSTATUS 값(0x00000103). 디스패치 함수가 반환해도 IRP는 살아 있다."
defined_in: "WDK 헤더 (ntstatus.h)"
related: ["[[IRP]]", "[[IoMarkIrpPending]]", "[[IoCompleteRequest]]", "[[NTSTATUS]]"]
status: draft
---

## 어떻게 쓰이나

- 드라이버가 요청을 지금 완료할 수 없을 때(데이터가 아직 안 옴, 큐에 넣고 기다림 등) 디스패치 함수에서 반환한다.
- 반환 전에 `IoMarkIrpPending(Irp)`로 현재 스택 위치에 보류 표시를 해야 한다.
- 나중에 조건이 충족되면 다른 문맥에서 `IoCompleteRequest`로 실제 완료한다.

## 헷갈리는 점

- 함수의 반환과 IRP의 완료는 다른 사건이다. `STATUS_PENDING`을 반환했다면 그 IRP는 끝나지 않았고, 호출자는 비동기로 기다린다.
- 보류 중인 IRP가 가리키던 사용자 버퍼는 요청을 보낸 프로세스 문맥에서만 유효하므로, 완료 시점에 그 버퍼를 어떻게 다루는지가 중요하다.

## 확인 방법

- [공식 NTSTATUS 목록](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)에서 값(0x00000103)을 확인한다.
