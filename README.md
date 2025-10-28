# Cybersecurity Attack Tree Generator

This project is a Streamlit web application that generates cybersecurity attack trees using Large Language Models (LLMs). It is designed to help security analysts visualize potential attack vectors and understand threat landscapes.

## Features

*   **LLM-Powered Attack Vector Generation**: Utilizes models like GPT-4, Groq, and local Ollama instances to brainstorm attack vectors.
*   **Interactive UI**: A user-friendly web interface built with Streamlit.
*   **Extensible Architecture**: The project is designed to be modular, with separate components for LLM integration, attack tree data structures, and visualization.

## Project Structure

```
LLM_Attack_Tree/
├── app.py              # Main Streamlit application
├── req.txt             # Python dependencies
├── .env                # Environment variables (for API keys)
├── attack_tree_env/    # Python virtual environment
├── src/                # Source code
│   ├── llm_integration.py
│   ├── attack_tree.py
│   ├── visualization.py
│   ├── capec_manager.py
│   └── cve_manager.py
├── data/               # Data files
└── tests/              # Tests
```

## Setup and Usage

1.  **Clone the repository:**
    ```bash
    git clone <repository-url>
    cd LLM_Attack_Tree
    ```

2.  **Create and activate the virtual environment:**
    On Windows:
    ```bash
    python -m venv attack_tree_env
    attack_tree_env\Scripts\activate
    ```
    On macOS/Linux:
    ```bash
    python -m venv attack_tree_env
    source attack_tree_env/bin/activate
    ```

3.  **Install the dependencies:**
    ```bash
    pip install -r req.txt
    ```

4.  **Set up your API keys:**
    Create a `.env` file in the root directory and add your API keys:
    ```
    OPENAI_API_KEY="your-openai-api-key"
    GROQ_API_KEY="your-groq-api-key"
    ```

5.  **Run the application:**
    ```bash
    streamlit run app.py
    ```

## Roadmap

*   [x] **Phase 1: Basic AI Integration**
*   [x] **Phase 2: Attack Tree Visualization**
*   [x] **Phase 3: CAPEC Integration**
*   [ ] **Phase 4: CVE Integration**
*   [ ] **Phase 5: Risk Scoring**
*   [ ] **Phase 6: Reporting and Exporting**
