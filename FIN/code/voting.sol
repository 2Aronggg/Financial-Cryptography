// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

contract Voting{

    // 1. 후보 구조체와 상태변수
    struct Candidate{
        string name;
        uint voteCnt;
    }

    Candidate[] private candidates;
    mapping(address => bool) public hasVoted;

    // 2. Voted 이벤트 기록
    event Voted(address indexed voter, uint indexed candidateidx);


    // 3. constructor
    // ["a", "b", "c", "d"]=candidatenames
    constructor(string[] memory candidateNames)
    {
        require(candidateNames.length>=2, "Need at least 2 candidates");
        require(candidateNames.length<=10, "at most 10 candidates)");

        for(uint i=0; i<candidateNames.length; i++)
        {
            require(bytes(candidateNames[i]).length>0, "empty name");
            candidates.push(Candidate(candidateNames[i], 0));
        }
    }

    // 4. Vote
    function vote(uint candidateidx) public {
        require(candidateidx<candidates.length, "Invalid candidate");
        require(!hasVoted[msg.sender], "already voted");

        hasVoted[msg.sender]=true;
        candidates[candidateidx].voteCnt+=1;
        emit Voted(msg.sender, candidateidx);

    }

    // 5. condidateCount getCandidate
    function candidateCount() public view returns(uint)
    {
        return candidates.length;
    }

    function getCandidate(uint candidateidx) public view returns(string memory name, uint voteCnt)
    {
        require (candidateidx < candidates.length, "Invalid candidate");
        Candidate storage candidate = candidates[candidateidx];
        return (candidate.name, candidate.voteCnt);
    }
}