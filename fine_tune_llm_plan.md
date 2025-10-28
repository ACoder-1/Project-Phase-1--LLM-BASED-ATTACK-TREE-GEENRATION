# Plan for Transitioning to a Fine-tuned Custom LLM

## 1. Introduction
This document outlines a detailed plan to transition the "Cybersecurity Attack Tree Generator" from its current reliance on external LLM APIs (OpenAI, Groq, Ollama) to a locally hosted, fine-tuned custom Large Language Model. This shift aims to improve performance, reduce costs, enhance data privacy, and provide greater control over the model's behavior for domain-specific tasks.

## 2. Current Approach (Brief Review)
The current system utilizes the `LLMIntegrator` class to interact with various LLM providers via their respective APIs. This involves sending attack goal descriptions and receiving generated attack vectors. While convenient for rapid prototyping and leveraging state-of-the-art models, this approach incurs API costs, introduces latency, and depends on external service availability.

## 3. Proposed Approach (Fine-tuned Custom LLM)

### 3.1. Why Fine-tuning?
*   **Domain Specificity:** Fine-tuning allows the LLM to specialize in cybersecurity attack tree generation, potentially leading to more accurate, relevant, and nuanced attack vectors compared to general-purpose models.
*   **Cost Reduction:** Eliminates per-token API costs, making the system more economical for high-volume usage.
*   **Reduced Latency:** Local inference can significantly reduce response times, improving user experience.
*   **Data Privacy:** Sensitive attack goal descriptions and generated content remain within the local environment, addressing potential privacy concerns.
*   **Offline Capability:** The system can function without an active internet connection to external LLM APIs.
*   **Customization & Control:** Full control over the model's architecture, training data, and inference parameters.

### 3.2. Model Selection
The choice of a base model for fine-tuning is critical. Considerations include:
*   **Open-Source Availability:** Prioritize models with permissive licenses (e.g., Apache 2.0, MIT) for commercial and research use.
*   **Model Size & Efficiency:** Balance performance with computational resources. Smaller, more efficient models (e.g., Llama 3 8B, Mistral, Phi-3) are preferable for local deployment.
*   **Architecture:** Transformer-based architectures are standard.
*   **Pre-training Data:** Models pre-trained on a broad range of text, including technical and security-related content, would be advantageous.

**Recommended Base Models (Initial Candidates):**
*   **Mistral 7B / Mixtral 8x7B:** Known for strong performance and efficiency.
*   **Llama 3 8B:** Meta's latest open-source model, highly capable.
*   **Phi-3 Mini:** Microsoft's small, yet powerful model, suitable for resource-constrained environments.

### 3.3. Data Collection and Preparation
This is the most crucial phase for successful fine-tuning.
*   **Data Sources:**
    *   **CAPEC Database:** Convert CAPEC entries (attack patterns, descriptions, typical consequences) into structured examples.
    *   **CVE Database:** Extract relevant information from CVEs (vulnerability descriptions, impacts, affected software) to inform attack vector details.
    *   **Existing Attack Trees:** If available, collect examples of manually created or previously generated attack trees.
    *   **Security Reports/Advisories:** Parse publicly available security reports, penetration test reports, and threat intelligence for real-world attack scenarios and methodologies.
    *   **Synthetic Data Generation:** Use the current API-based LLM to generate a large dataset of (attack goal, attack vectors) pairs, which can then be used for fine-tuning. This is a powerful way to bootstrap the dataset.
*   **Data Format:** The data needs to be formatted for instruction-tuning. A common format is:
    ```json
    [
      {
        "instruction": "Generate attack vectors for the goal: 'Compromise IoT smart lock'",
        "input": "",
        "output": "1. Exploit weak default credentials
2. Bypass physical security measures
3. Intercept and replay wireless communications
4. Exploit firmware vulnerabilities"
      },
      {
        "instruction": "Elaborate on 'Exploit weak default credentials' for an IoT smart lock.",
        "input": "",
        "output": "Description: Attacker gains access by using factory default usernames and passwords that were not changed by the user. Difficulty: Low. Prerequisites: Device uses default credentials. Potential Impact: Full control over the lock. Detection Difficulty: Low (login attempts)."
      }
    ]
    ```
    Or a conversational format:
    ```json
    [
      {
        "messages": [
          {"role": "user", "content": "Generate attack vectors for the goal: 'Compromise IoT smart lock'"},
          {"role": "assistant", "content": "1. Exploit weak default credentials
2. Bypass physical security measures
3. Intercept and replay wireless communications
4. Exploit firmware vulnerabilities"}
        ]
      }
    ]
    ```
*   **Data Cleaning and Augmentation:**
    *   Remove duplicates, irrelevant information, and malformed entries.
    *   Augment data by rephrasing instructions, varying attack goals, and generating diverse attack vectors for the same goal.
    *   Ensure a balanced dataset to avoid bias towards certain attack types.

### 3.4. Fine-tuning Process
*   **Frameworks:**
    *   **Hugging Face Transformers:** The de-facto standard for LLM fine-tuning. Provides tools for loading models, tokenizers, and training loops.
    *   **PEFT (Parameter-Efficient Fine-tuning) libraries (e.g., LoRA, QLoRA):** Essential for fine-tuning large models on consumer-grade GPUs by only training a small number of additional parameters.
*   **Hardware Requirements:**
    *   A GPU with sufficient VRAM (e.g., 16GB for 7B models with QLoRA, more for larger models or full fine-tuning).
    *   Cloud GPU instances (e.g., AWS EC2, Google Cloud, Azure ML) may be necessary if local hardware is insufficient.
*   **Training Parameters:**
    *   **Epochs:** Start with a few epochs (e.g., 3-5) and monitor performance.
    *   **Batch Size:** Limited by VRAM. Use gradient accumulation if small batch sizes are necessary.
    *   **Learning Rate:** Typically small (e.g., 1e-5 to 5e-5) for fine-tuning.
    *   **Optimizer:** AdamW is a common choice.
    *   **Quantization:** Use 4-bit or 8-bit quantization (e.g., via `bitsandbytes`) to reduce memory footprint.
*   **Monitoring:** Use tools like Weights & Biases or TensorBoard to track training loss, evaluation metrics, and model performance.

### 3.5. Deployment
*   **Local Inference:**
    *   **Hugging Face `pipeline`:** Simplest way to load and use the fine-tuned model for inference.
    *   **`transformers` library directly:** For more control over inference.
    *   **`llama.cpp` / `ollama`:** For highly optimized CPU/GPU inference, especially for quantized models. This would allow the model to be run locally similar to how Ollama is currently used.
*   **Integration with `LLMIntegrator`:**
    *   Modify `llm_integration.py` to include a new option for "Fine-tuned Local Model".
    *   This option will load the fine-tuned model and tokenizer locally and perform inference using the chosen framework (e.g., Hugging Face `pipeline`).
    *   The `generate_attack_vectors` method will be updated to call the local model instead of an API.

### 3.6. Evaluation
*   **Quantitative Metrics:**
    *   **Perplexity:** Measures how well the model predicts a sample of text.
    *   **ROUGE/BLEU scores:** For comparing generated text against reference attack vectors (if a golden dataset is available).
*   **Qualitative Evaluation:**
    *   **Human Review:** Subject matter experts (cybersecurity analysts) evaluate the relevance, accuracy, completeness, and creativity of generated attack vectors.
    *   **Attack Tree Validity:** Assess if the generated attack vectors logically contribute to the overall attack goal and form a coherent attack tree.
    *   **CAPEC/CVE Mapping Accuracy:** Verify if the model's outputs align well with CAPEC patterns and relevant CVEs.

## 4. Impact on Existing Codebase
*   **`llm_integration.py`:** This file will undergo significant changes.
    *   Addition of logic to load and interact with the fine-tuned model locally.
    *   Removal or modification of API-specific client code for OpenAI/Groq if they are no longer primary.
*   **`req.txt`:** New dependencies will be added (e.g., `transformers`, `accelerate`, `bitsandbytes`, `peft`, `torch`).
*   **Data Storage:** A new directory (e.g., `models/fine_tuned_llm`) will be needed to store the fine-tuned model weights and tokenizer.
*   **Configuration:** Update `app.py` or introduce a new configuration file to specify the path to the local model.

## 5. Challenges and Considerations
*   **Computational Resources:** Fine-tuning and running large LLMs locally can be resource-intensive.
*   **Data Quality and Quantity:** The performance of the fine-tuned model heavily depends on the quality and diversity of the training data.
*   **Model Drift:** Over time, the fine-tuned model might become less effective if the nature of attack patterns or vulnerabilities changes significantly, requiring periodic re-fine-tuning.
*   **Security of Local Model:** Ensure the local model inference environment is secure.
*   **Maintenance:** Managing and updating the fine-tuned model will require ongoing effort.

## 6. Timeline (High-Level Estimation)

*   **Phase 1: Data Collection & Preparation (2-4 weeks)**
    *   Identify and gather data sources.
    *   Develop scripts for data extraction and formatting.
    *   Initial data cleaning and augmentation.
*   **Phase 2: Base Model Selection & Environment Setup (1 week)**
    *   Research and select base model candidates.
    *   Set up fine-tuning environment (hardware, software).
*   **Phase 3: Fine-tuning & Iteration (3-6 weeks)**
    *   Initial fine-tuning runs.
    *   Hyperparameter tuning.
    *   Iterative data augmentation and re-fine-tuning based on evaluation.
*   **Phase 4: Deployment & Integration (1-2 weeks)**
    *   Integrate fine-tuned model into `LLMIntegrator`.
    *   Test local inference.
*   **Phase 5: Comprehensive Evaluation & Refinement (1-2 weeks)**
    *   Thorough qualitative and quantitative evaluation.
    *   Address any identified issues.

This plan provides a comprehensive roadmap for transitioning to a fine-tuned custom LLM, addressing key aspects from data preparation to deployment and evaluation.
