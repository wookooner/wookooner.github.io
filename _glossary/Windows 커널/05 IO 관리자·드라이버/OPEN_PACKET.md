---
title: "OPEN_PACKET"
ko: "파일 열기 요청 묶음"
kind: struct
aliases: ["_OPEN_PACKET", "ParseContext"]
summary: "IopCreateFile이 파일 열기 인자(Options, CreateOptions, EA 버퍼 등)를 담아 ObOpenObjectByName의 ParseContext로 넘기는 내부 구조체. 장치의 파스 루틴 IopParseDevice가 이걸 읽어 IRP를 만든다."
defined_in: 'ntoskrnl.exe 내부 (문서화되지 않음, 필드 구성은 버전마다 다름. ReactOS 소스에 비슷한 정의가 있다)'
related: ["[[IoCreateFile]]", "[[ObOpenObjectByName]]", "[[Parse procedure]]", "[[IRP]]", "[[IO_FORCE_ACCESS_CHECK]]", "[[Extended attributes]]"]
status: draft
---

## 어떻게 쓰이나

- `NtCreateFile`·`IoCreateFile`의 인자는 결국 이 구조체 하나에 담겨 Object Manager를 지나간다. Object Manager는 내용을 보지 않고 [[Parse procedure|파스 루틴]]에 그대로 넘긴다.
- `IopParseDevice`가 이 값을 읽어 `FILE_OBJECT`와 IRP_MJ_CREATE용 [[IRP]]를 만든다. IFAC가 있으면 이 단계에서 IRP 스택에 `SL_FORCE_ACCESS_CHECK`를 켠다.

## 헷갈리는 점

- `ParseContext`는 `ObOpenObjectByName`의 일반 인자 이름이다. 파일·장치를 열 때 그 자리에 들어가는 것이 OPEN_PACKET이다.
- IFAC는 IopCreateFile이 확인하지 않고 `Options`에 실어 전달만 한다(P0 글의 요약 코드).

## 확인 방법

- 공개 심볼에 타입이 있으면 WinDbg `dt nt!_OPEN_PACKET`. 없으면 `IopParseDevice`의 인자를 따라가 본다.
