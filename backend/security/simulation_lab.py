
# PHONEGUARD AI
# Cybersecurity Simulation Lab
# Safe, educational cybersecurity scenarios


SIMULATION_SCENARIOS = [
    {
        "id": "phishing_email",
        "title": "Phishing Email Simulation",
        "category": "Phishing",
        "difficulty": "Beginner",
        "description": (
            "You receive an unexpected email claiming that "
            "your bank account will be blocked unless you "
            "verify your details immediately."
        ),
        "question": "What should you do?",
        "options": [
            {
                "id": "A",
                "text": "Click the link and enter your bank details."
            },
            {
                "id": "B",
                "text": "Ignore the warning signs and reply."
            },
            {
                "id": "C",
                "text": "Avoid the link and contact the bank through its official website or number."
            },
            {
                "id": "D",
                "text": "Forward the email to friends."
            }
        ],
        "correct_answer": "C",
        "explanation": (
            "Phishing emails often create urgency to trick "
            "people into revealing sensitive information. "
            "Never use suspicious links to access your account."
        ),
        "safety_tip": (
            "Verify unexpected messages through official "
            "communication channels."
        )
    },
    {
        "id": "password_security",
        "title": "Password Security Simulation",
        "category": "Password Security",
        "difficulty": "Beginner",
        "description": (
            "You are creating a password for an important "
            "online account."
        ),
        "question": "Which password is the safest choice?",
        "options": [
            {
                "id": "A",
                "text": "12345678"
            },
            {
                "id": "B",
                "text": "password123"
            },
            {
                "id": "C",
                "text": "Your name and birth year"
            },
            {
                "id": "D",
                "text": "A long, unique password or passphrase"
            }
        ],
        "correct_answer": "D",
        "explanation": (
            "Long, unique passwords or passphrases are "
            "harder to guess. Reusing passwords increases "
            "the impact of account breaches."
        ),
        "safety_tip": (
            "Use a unique password for every important "
            "account and consider a password manager."
        )
    },
    {
        "id": "public_wifi",
        "title": "Public Wi-Fi Security Simulation",
        "category": "Network Security",
        "difficulty": "Intermediate",
        "description": (
            "You are at a public cafe. A free Wi-Fi network "
            "is available, but you cannot verify who operates it."
        ),
        "question": "What is the safest action?",
        "options": [
            {
                "id": "A",
                "text": "Connect and perform online banking immediately."
            },
            {
                "id": "B",
                "text": "Verify the network with the venue and avoid sensitive activities on untrusted networks."
            },
            {
                "id": "C",
                "text": "Share your password with other users."
            },
            {
                "id": "D",
                "text": "Disable all security settings."
            }
        ],
        "correct_answer": "B",
        "explanation": (
            "Untrusted public networks can expose users "
            "to privacy and security risks. A network name "
            "alone does not prove that it is legitimate."
        ),
        "safety_tip": (
            "Verify public Wi-Fi with the venue. Use mobile "
            "data for sensitive activities when possible."
        )
    },
    {
        "id": "social_engineering",
        "title": "Social Engineering Simulation",
        "category": "Social Engineering",
        "difficulty": "Intermediate",
        "description": (
            "Someone calls claiming to be technical support. "
            "They ask for your one-time password (OTP) to "
            "fix an urgent account problem."
        ),
        "question": "How should you respond?",
        "options": [
            {
                "id": "A",
                "text": "Share the OTP because they sound trustworthy."
            },
            {
                "id": "B",
                "text": "Share your account password instead."
            },
            {
                "id": "C",
                "text": "Refuse, end the call, and contact official support."
            },
            {
                "id": "D",
                "text": "Send the OTP through a message."
            }
        ],
        "correct_answer": "C",
        "explanation": (
            "Attackers may impersonate trusted people or "
            "organizations to manipulate users. Legitimate "
            "support should not ask you to disclose an OTP."
        ),
        "safety_tip": (
            "Never share OTPs, passwords, or recovery codes "
            "with anyone."
        )
    }
]


def get_simulation_scenarios():
    """
    Return simulation scenarios without revealing
    their correct answers.
    """

    public_scenarios = []

    for scenario in SIMULATION_SCENARIOS:
        public_scenarios.append({
            "id": scenario["id"],
            "title": scenario["title"],
            "category": scenario["category"],
            "difficulty": scenario["difficulty"],
            "description": scenario["description"],
            "question": scenario["question"],
            "options": scenario["options"]
        })

    return {
        "success": True,
        "total_scenarios": len(public_scenarios),
        "scenarios": public_scenarios
    }


def evaluate_simulation(scenario_id, selected_answer):
    """
    Evaluate a user's answer to a simulation scenario.
    """

    if not isinstance(scenario_id, str):
        raise ValueError("Invalid scenario ID.")

    if not isinstance(selected_answer, str):
        raise ValueError("Invalid answer.")

    scenario = next(
        (
            item for item in SIMULATION_SCENARIOS
            if item["id"] == scenario_id
        ),
        None
    )

    if scenario is None:
        raise ValueError("Simulation scenario not found.")

    selected_answer = selected_answer.strip().upper()

    valid_answers = [
        option["id"] for option in scenario["options"]
    ]

    if selected_answer not in valid_answers:
        raise ValueError("Please select a valid answer.")

    is_correct = (
        selected_answer == scenario["correct_answer"]
    )

    return {
        "success": True,
        "scenario_id": scenario_id,
        "selected_answer": selected_answer,
        "correct_answer": scenario["correct_answer"],
        "is_correct": is_correct,
        "score": 1 if is_correct else 0,
        "explanation": scenario["explanation"],
        "safety_tip": scenario["safety_tip"],
        "message": (
            "Correct answer! Well done."
            if is_correct
            else "Incorrect answer. Learn from the explanation below."
        )
    }
