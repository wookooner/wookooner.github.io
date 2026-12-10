---
title: "WS2IFSL"
ko: "Winsock2 IFS 계층 드라이버"
kind: component
aliases: ["ws2ifsl.sys", "NifsSct", "NifsPvd", "Winsock2 IFS Layer"]
summary: "IFS 핸들을 직접 만들지 못하는 Winsock 서비스 공급자를 위해 소켓을 파일 핸들처럼 보이게 해 주는 드라이버. 원문에서는 RequestorMode를 그대로 APC 설정에 쓰는 Receiver 사례로 나온다."
defined_in: 'C:\Windows\System32\drivers\ws2ifsl.sys (장치 \Device\WS2IFSL)'
related: ["[[Initiator and Receiver]]", "[[APC]]", "[[Extended attributes]]", "[[SMEP]]", "[[kCFG]]", "[[IRP]]"]
status: draft
---

## 어떻게 쓰이나

- 파일을 만들 때 [[Extended attributes|EA]]로 종류를 받는다. `NifsPvd`는 프로세스 파일, `NifsSct`는 소켓 파일이다.
- 요청이 끝났음을 알릴 때 호출한 프로세스 안에서 [[APC]]를 실행한다.

## 헷갈리는 점

- APC를 설정할 때 `Irp->RequestorMode`를 그대로 쓴다. KernelMode로 열리면 콜백 APC가 커널 모드로 돈다(P0 글).
- 최신 Windows 10에서는 APC 루틴이 사용자 주소면 [[SMEP]]/[[kCFG]] 때문에 버그체크로 끝나서, 바로 코드 실행으로 이어지지는 않았다.

## 확인 방법

- `lm m ws2ifsl`
- `!drvobj ws2ifsl 2` 로 IRP_MJ_CREATE 핸들러 주소 확인.
