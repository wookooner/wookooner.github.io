---
title: "FILE_OBJECT"
ko: "커널 파일 객체"
kind: "struct"
aliases: ["_FILE_OBJECT"]
summary: "열린 파일 또는 장치에 대한 I/O 상태를 표현하는 커널 객체의 구조체다."
defined_in: "Windows I/O 객체"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

같은 파일을 두 번 열면 같은 파일을 대상으로 하더라도 서로 다른 파일 객체가 생길 수 있다. 반대로 열린 핸들을 복제하면 두 핸들이 같은 파일 객체를 참조할 수 있다. 파일 이름, 핸들 값, 파일 객체의 주소를 구분해서 읽는다.

## 헷갈리는 점

CreateFile은 열기를 요청하는 함수이며 FILE_OBJECT는 그 함수의 별칭이 아니다.

## 확인 방법

수집 문헌 016번(「Investigating Filter Communication Ports」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp).
