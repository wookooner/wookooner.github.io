---
title: "Smb2CreateFile"
ko: "SMB2 CREATE 요청 처리 함수"
kind: function
aliases: []
summary: "srv2.sys 안에서 클라이언트의 SMB2 CREATE 요청을 받아 실제로 파일을 여는 내부 함수. 시스템 스레드에서 IoCreateFileEx를 부른다."
defined_in: 'srv2.sys 내부 함수 (문서화되지 않음, 이름은 P0 글 기준)'
related: ["[[srv2.sys]]", "[[SrvGraftName]]", "[[IoCreateFile]]", "[[System thread]]", "[[Initiator and Receiver]]"]
status: draft
---

## 어떻게 쓰이나

- `IoCreateFileEx`에 IFAC와 `IO_STOP_ON_SYMLINK`를 준다. 이미 KernelMode라 INPC는 필요 없다. → [[IoCreateFile]]
- 리파스 포인트에서 멈추면 `STATUS_STOPPED_ON_SYMLINK`와 `REPARSE_DATA_BUFFER`를 받는다. 마운트 포인트면 [[SrvGraftName]]으로 경로를 다시 만든다.

## 헷갈리는 점

- IFAC를 주므로 RequestorMode는 KernelMode이고 IRP에는 SFAC가 켜진다. SFAC를 무시하는 Receiver와 만나면 문제가 된다. → [[SL_FORCE_ACCESS_CHECK]]

## 확인 방법

- srv2.sys 심볼을 받은 뒤 `x srv2!Smb2CreateFile*`. 내부 함수라 이름은 빌드마다 다를 수 있다.
