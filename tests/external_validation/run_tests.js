const fs = require('fs');
const path = require('path');
const engine = require('../../engine.js');
const { PSLParser, SemanticResolver, ConflictDetector, AWSGenerator } = engine;

function runScenarioE1() {
    console.log("=== Scenario E1 ===");
    const yamlB = fs.readFileSync(path.join(__dirname, 'pol-ext-001b.yaml'), 'utf8');
    
    // Parse & Resolve
    const astB = PSLParser.parse(yamlB);
    const resolvedB = SemanticResolver.resolve(astB);
    
    // Generate AWS
    const awsB = AWSGenerator.generate(resolvedB);
    console.log("E1b AWS IAM Generated:\n", JSON.stringify(awsB, null, 2));
}

function runScenarioE2() {
    console.log("\n=== Scenario E2 ===");
    const yamlA = fs.readFileSync(path.join(__dirname, 'pol-ext-002a.yaml'), 'utf8');
    const yamlB = fs.readFileSync(path.join(__dirname, 'pol-ext-002b.yaml'), 'utf8');
    
    // Parse & Resolve
    const astA = PSLParser.parse(yamlA);
    const resolvedA = SemanticResolver.resolve(astA);
    const astB = PSLParser.parse(yamlB);
    const resolvedB = SemanticResolver.resolve(astB);
    
    // Combine for conflict detection
    const combinedResolved = {
        metadata: resolvedA.metadata,
        subjects: [...resolvedA.subjects, ...resolvedB.subjects],
        resources: [...resolvedA.resources, ...resolvedB.resources],
        rules: [...resolvedA.rules, ...resolvedB.rules],
        conditions: resolvedA.conditions // simplification
    };
    
    const conflicts = ConflictDetector.detect(combinedResolved, {
        detectShadow: true,
        detectConflict: true,
        detectOverperm: true
    });
    
    console.log("E2 Conflicts Detected:", JSON.stringify(conflicts, null, 2));
    
    // Generate AWS for 2b
    const awsB = AWSGenerator.generate(resolvedB);
    console.log("E2b AWS IAM Generated:\n", JSON.stringify(awsB, null, 2));
}

function runScenarioE3() {
    console.log("\n=== Scenario E3 ===");
    const yamlB = fs.readFileSync(path.join(__dirname, 'pol-ext-003b.yaml'), 'utf8');
    
    const astB = PSLParser.parse(yamlB);
    const resolvedB = SemanticResolver.resolve(astB);
    
    const awsB = AWSGenerator.generate(resolvedB);
    console.log("E3b AWS IAM Generated:\n", JSON.stringify(awsB, null, 2));
}

runScenarioE1();
runScenarioE2();
runScenarioE3();
