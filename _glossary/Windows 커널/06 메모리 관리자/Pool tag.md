---
title: "풀 태그"
ko: "Pool tag"
kind: concept
aliases: ["Pool tag", "Tag", "pooltag.txt"]
summary: "풀 할당마다 붙이는 4글자 식별자. 어떤 드라이버·구성요소가 할당했는지 추적하는 데 쓴다."
related: ["[[Kernel pool]]", "[[ExAllocatePool2]]", "[[POOL_HEADER]]"]
status: draft
---

## 어떻게 쓰이나

- C 코드에서 `'gaTM'`처럼 문자 상수로 쓰면 메모리에는 거꾸로(리틀 엔디언) 저장되어 도구에서 `MTag`로 보인다.
- 커널 태그 예: `Proc`(프로세스 객체), `Thre`(스레드), `Toke`(토큰), `File`(파일 객체), `Irp `(IRP).
- 태그별 사용량을 보면 메모리 누수 드라이버를 찾을 수 있다.

## 헷갈리는 점

- [[Pool spray]] 설명에서 "태그가 같은 객체를 대량 할당" 같은 표현이 나온다. 태그는 할당자 정보일 뿐 배치를 정하지 않는다. 배치는 크기·풀 종류가 정한다.

## 확인 방법

- `!poolused 2`, `!poolfind Toke`, `!pool <주소>`; 도구: poolmon; 태그 설명 파일 `pooltag.txt`
