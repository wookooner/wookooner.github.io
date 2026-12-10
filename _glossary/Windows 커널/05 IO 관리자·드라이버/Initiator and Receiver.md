---
title: "Initiator / Receiver"
ko: "요청을 시작하는 쪽 / 받는 쪽"
kind: concept
aliases: ["Initiator/Receiver", "Initiator", "Receiver", "이니시에이터", "리시버"]
summary: "Access mode mismatch 버그를 이루는 두 부품. Initiator는 KernelMode로 파일·장치를 여는 커널 코드이고, Receiver는 그 IRP_MJ_CREATE를 받아 RequestorMode만 보고 판단하는 드라이버다."
defined_in: 'James Forshaw(Project Zero, 2019) 글에서 붙인 이름. Windows 헤더나 공식 문서의 용어는 아니다'
related: ["[[Access mode mismatch]]", "[[IoCreateFile]]", "[[PreviousMode]]", "[[SL_FORCE_ACCESS_CHECK]]", "[[IO_FORCE_ACCESS_CHECK]]", "[[OBJ_FORCE_ACCESS_CHECK]]", "[[IRP]]"]
status: draft
---

## 어떻게 쓰이나

- **Initiator**: 사용자 요청을 처리하다가 `IoCreateFile*`/`FltCreateFile*`로 파일을 여는 커널 코드. INPC를 줬거나 [[System thread|시스템 스레드]]라서 AccessMode가 KernelMode가 되면, IRP의 `RequestorMode`도 KernelMode가 된다.
- **Receiver**: 그 IRP_MJ_CREATE를 처리하는 드라이버. `RequestorMode == KernelMode`만 보고 "커널이 보낸 요청"으로 믿어 검사를 건너뛰면 Receiver 버그다.
- 둘이 함께 있어야 문제가 된다. 사용자가 경로(객체 이름)를 조종할 수 있는 Initiator와, 검사를 건너뛰는 Receiver가 만나야 한다.
- 원문 사례: Initiator는 `NtSetInformationFile`(이름 바꾸기)과 [[srv2.sys|SMBv2 서버]], Receiver는 [[WS2IFSL]]과 NPFS([[Named pipe]]).

## 헷갈리는 점

- 한쪽만으로는 취약점이 아니다. MSRC가 찾은 후보(Initiator 11개, Receiver 16개)에서도 바로 LPE가 되는 조합은 없었다.
- Initiator가 [[OBJ_FORCE_ACCESS_CHECK]]를 주면 어떤 Receiver와 만나도 안전하다.
- IFAC만 주면 RequestorMode는 KernelMode 그대로이고 [[SL_FORCE_ACCESS_CHECK]]만 켜진다. 그 표시를 확인하는 건 Receiver의 몫이다.

## 확인 방법

- Initiator 후보: 드라이버 import에서 `IoCreateFile*`/`FltCreateFile*`를 찾고, 호출부의 `Options`와 `OBJECT_ATTRIBUTES.Attributes` 인자를 본다.
- Receiver 후보: `IoCreateDevice`를 import하면서 `SeAccessCheck`, `ObReferenceObjectByHandle`처럼 AccessMode를 받는 API를 쓰는 드라이버의 IRP_MJ_CREATE 핸들러를 본다.
